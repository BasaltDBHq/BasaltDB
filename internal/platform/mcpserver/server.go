// Package mcpserver serves an agent's tools. The engine serves them to
// `basalt mcp` over ConnectRPC on the agent's own Unix socket (link.go); the
// shim speaks MCP to the client and calls the engine here. The package holds
// no MCP code: the tool set, the call (budget, panic, error body) and the
// rendered result text are the engine's; the MCP shape is the shim's.
package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"runtime/debug"

	"github.com/basaltdbhq/basaltdb/internal/core/budget"
	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
)

// Tool is one tool: its listing and its handler. InputSchema is the JSON
// Schema of the arguments. Call returns a value rendered as JSON text, or an
// error; a *ToolError keeps its code in the body.
type Tool struct {
	Name        string
	Description string
	InputSchema map[string]any
	Call        func(ctx context.Context, args json.RawMessage) (any, error)
}

// SchemaJSON is t's InputSchema as JSON; with none, an object.
func (t Tool) SchemaJSON() ([]byte, error) {
	if t.InputSchema == nil {
		return []byte(`{"type":"object"}`), nil
	}
	return json.Marshal(t.InputSchema)
}

// Info is what the engine says of itself in the hello answer.
type Info struct {
	Version string
	// Notice, optional, is a short text for the agent to relay (an update
	// notice); "" when there is none. The shim adds it to its first
	// successful result.
	Notice func() string
	// OnPanic, optional, is called when a tool panics, with the tool's
	// name, the panic value and the stack. It logs the panic under an
	// error id and saves a crash report, and returns the error id and the
	// report's id ("" when it saved none). With it set, the panic ends that
	// call with an INTERNAL error carrying both instead of the process;
	// without it the panic is not recovered.
	OnPanic func(tool string, v any, stack []byte) (errorID, reportID string)
	// OperatedBy and PagesOrigin go in the hello answer.
	OperatedBy  string
	PagesOrigin string
}

// Uploads take a plugin's files from basalt mcp (CONTRACT.md, MCP tools,
// request_plugin). An error is the tool error the shim answers with.
type Uploads interface {
	Begin(ctx context.Context) (uploadID string, maxPartBytes int, err error)
	Part(ctx context.Context, uploadID, path string, offset int64, data []byte) (gotPath string, size int64, err error)
}

// AccessChecker checks the agent's role for basalt init --remote on the
// engine's own database path (CONTRACT.md, Setup, basalt init --remote). An
// error is the tool error init prints with its own steps.
type AccessChecker interface {
	CheckAccess(ctx context.Context, setupID string) (Access, error)
}

// Access is what CheckAccess found: which credential logs in (AccessOwn,
// AccessPending or AccessRefused), the guard version it reads and whether
// the pending setup is recorded.
type Access struct {
	Login         string
	GuardVersion  int
	SetupRecorded bool
}

// The logins CheckAccess answers.
const (
	AccessOwn     = "OWN"
	AccessPending = "PENDING"
	AccessRefused = "REFUSED"
)

// Server serves a fixed set of tools.
type Server struct {
	info    Info
	tools   []Tool
	byName  map[string]Tool
	uploads Uploads
	access  AccessChecker
	minShim int
}

// NewServer returns a server for tools. It panics on a duplicate or unnamed
// tool, or a tool without a handler.
func NewServer(info Info, tools ...Tool) *Server {
	byName := make(map[string]Tool, len(tools))
	for _, t := range tools {
		if t.Name == "" || t.Call == nil {
			panic("mcp: tool needs a name and a handler")
		}
		if _, dup := byName[t.Name]; dup {
			panic("mcp: duplicate tool " + t.Name)
		}
		byName[t.Name] = t
	}
	return &Server{info: info, tools: tools, byName: byName, minShim: MinShimProtocol}
}

// WithUploads serves the plugin upload calls; without it they answer
// Unimplemented and the shim uploads nothing.
func (s *Server) WithUploads(u Uploads) *Server {
	s.uploads = u
	return s
}

// WithAccessCheck serves CheckAccess; without it the call answers
// Unimplemented and basalt init --remote logs in directly.
func (s *Server) WithAccessCheck(c AccessChecker) *Server {
	s.access = c
	return s
}

// WithMinShimProtocol sets the oldest shim protocol the server accepts; the
// default is MinShimProtocol.
func (s *Server) WithMinShimProtocol(n int) *Server {
	s.minShim = n
	return s
}

// Tools are the server's tools, in the order given.
func (s *Server) Tools() []Tool { return s.tools }

// Lookup is the tool called name.
func (s *Server) Lookup(name string) (Tool, bool) {
	t, ok := s.byName[name]
	return t, ok
}

// Call runs tool with args and the call's _meta, and renders its answer:
// the result text and whether it is an error. A panic ends the call with an
// INTERNAL error when OnPanic is set (CONTRACT.md, Crash reports).
func Call(ctx context.Context, tool Tool, args, meta json.RawMessage, onPanic func(string, any, []byte) (string, string)) (text string, isError bool) {
	if len(args) == 0 {
		args = json.RawMessage(`{}`)
	}
	out, err := call(withMeta(ctx, meta), tool, args, onPanic)
	return Render(out, err)
}

func call(ctx context.Context, tool Tool, args json.RawMessage, onPanic func(string, any, []byte) (string, string)) (out any, err error) {
	if onPanic != nil {
		defer func() {
			v := recover()
			if v == nil {
				return
			}
			out, err = nil, guidance.PanicError(onPanic(tool.Name, v, debug.Stack()))
		}()
	}
	// One result budget for every read the call makes (CONTRACT.md,
	// QUERY_TIMEOUT SIZE_LIMIT).
	return tool.Call(budget.With(ctx), args)
}

// Render is a tool's answer as the result text the agent reads: the value,
// or the error body (a *ToolError with its docsUrl, any other error as its
// message), as indented JSON.
func Render(out any, err error) (text string, isError bool) {
	if err == nil {
		return indent(out), false
	}
	var te *toolresult.ToolError
	if errors.As(err, &te) {
		return ErrorText(te), true
	}
	return indent(map[string]string{"message": err.Error()}), true
}

// ErrorText is te's body with docsUrl set from its code (on a copy: te may
// be shared).
func ErrorText(te *toolresult.ToolError) string {
	out := *te
	if out.DocsURL == "" && out.Code != "" {
		out.DocsURL = toolresult.DocsURL(out.Code)
	}
	return indent(&out)
}

func indent(v any) string {
	text, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err.Error()
	}
	return string(text)
}
