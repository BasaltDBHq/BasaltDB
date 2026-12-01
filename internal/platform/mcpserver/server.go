// Package mcpserver serves the Model Context Protocol through the official
// Go SDK: newline-delimited JSON-RPC 2.0 over any byte stream (stdio for a
// local agent, or a Unix socket connection between the MCP shim and the
// engine). A line front answers basalt's own methods (the shim's hello and
// the methods beside MCP) and hands every other line to one SDK session per
// connection. The tool set itself is defined by the engine (CONTRACT.md).
package mcpserver

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"runtime/debug"
	"sync/atomic"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"

	"github.com/basaltdbhq/basaltdb/internal/core/budget"
	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
)

const scannerInitSize = 64 * 1024

// MaxMessageBytes is the longest message the server reads; the shim's
// stdio relay reads both sides to the same length.
const MaxMessageBytes = 16 << 20

// Tool is one MCP tool: its listing and its handler. InputSchema is the JSON
// Schema of the arguments. Call returns a value rendered as JSON text, or an
// error; a *ToolError keeps its code on the wire.
type Tool struct {
	Name        string
	Description string
	InputSchema map[string]any
	Call        func(ctx context.Context, args json.RawMessage) (any, error)
}

// Info names the server in the initialize result.
type Info struct {
	Name         string
	Version      string
	Instructions string
	// Notice, optional, is a short text for the agent to relay (an update
	// notice); "" when there is none. A connection's first successful tool
	// result carries it as an extra text item.
	Notice func() string
	// OnPanic, optional, is called when a tool panics, with the tool's
	// name, the panic value and the stack. It logs the panic under an
	// error id and saves a crash report, and returns the error id and the
	// report's id ("" when it saved none). With it set, the panic ends that
	// call with an INTERNAL error carrying both instead of the process;
	// without it the panic is not recovered.
	OnPanic func(tool string, v any, stack []byte) (errorID, reportID string)
	// OperatedBy and PagesOrigin, optional, go in the hello answer
	// (Hello.OperatedBy, Hello.PagesOrigin).
	OperatedBy  string
	PagesOrigin string
}

// session is the state of one Serve connection.
type session struct{ noticed atomic.Bool }

// Server serves a fixed set of tools.
type Server struct {
	info   Info
	tools  []Tool
	byName map[string]Tool
	// methods are JSON-RPC methods beside MCP's own, for basalt mcp only
	// (WithMethods).
	methods map[string]MethodFunc

	minShim int
}

// MCP methods the front reads, and the JSON-RPC version tag.
const (
	methodInitialize = "initialize"
	methodPing       = "ping"
	jsonrpcVersion   = "2.0"
)

// sdkMethods are the requests the go-sdk server answers (its
// serverMethodInfos), which a method beside MCP's own may not shadow.
var sdkMethods = map[string]bool{
	methodInitialize: true, methodPing: true,
	"tools/list": true, "tools/call": true,
	"prompts/list": true, "prompts/get": true,
	"resources/list": true, "resources/templates/list": true, "resources/read": true,
	"resources/subscribe": true, "resources/unsubscribe": true,
	"completion/complete": true, "logging/setLevel": true,
	"server/discover": true, "subscriptions/listen": true,
}

// MethodFunc serves one JSON-RPC method beside MCP's own. An error that is
// a *ToolError is answered as a server error carrying it as data; any other
// error as a server error with its text.
type MethodFunc func(ctx context.Context, params json.RawMessage) (any, error)

// WithMethods adds JSON-RPC methods beside MCP's own: the ones basalt mcp
// calls on a connection of its own (CONTRACT.md, MCP tools, request_plugin).
// A name that is one of MCP's methods panics.
func (s *Server) WithMethods(methods map[string]MethodFunc) *Server {
	for name := range methods {
		if sdkMethods[name] || name == HelloMethod {
			panic("mcp: method " + name + " is MCP's own")
		}
	}
	s.methods = methods
	return s
}

// WithMinShimProtocol sets the oldest shim protocol Serve accepts; the
// default is MinShimProtocol. A connection whose shim is older gets every
// request answered with ErrCodeVersionMismatch.
func (s *Server) WithMinShimProtocol(n int) *Server {
	s.minShim = n
	return s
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

// Request is a JSON-RPC 2.0 request or notification (no id).
type Request struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// Response is a JSON-RPC 2.0 response.
type Response struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id"`
	Result  any       `json:"result,omitempty"`
	Error   *RPCError `json:"error,omitempty"`
}

// RPCError is a JSON-RPC 2.0 error object. Data, on a server error of a
// method beside MCP's own, is the *ToolError it answers with.
type RPCError struct {
	Code    int                   `json:"code"`
	Message string                `json:"message"`
	Data    *toolresult.ToolError `json:"data,omitempty"`
}

// Serve reads one JSON-RPC message per line from in and writes one response
// per request to out, until in ends or ctx is done. Notifications get no
// response. When in ends, every request read is answered before Serve
// returns; when ctx is done, the calls still running are cancelled and may
// go unanswered. Callers must keep logs off out.
func (s *Server) Serve(ctx context.Context, in io.Reader, out io.Writer) error {
	return s.ServeGated(ctx, in, out, openGate{})
}

// ServeGated is Serve with every request admitted by gate: a request gate
// refuses is answered with ErrCodeRestarting and not run. The hello and
// notifications are not gated.
//
// A read of in that fails on its deadline while requests are pending waits
// for their answers and then reads on, so a gate that sets a read deadline
// each time it ends a request (an engine draining for a restart) keeps the
// connection read for that long after its last answer.
func (s *Server) ServeGated(ctx context.Context, in io.Reader, out io.Writer, gate Gate) error {
	f := s.newFront(out, gate)
	lr := newLineReader(in, MaxMessageBytes)
	for {
		line, err := lr.next()
		if err != nil {
			if timedOut(err) && f.awaitAnswers(ctx) {
				continue
			}
			f.close(ctx)
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if err := ctx.Err(); err != nil {
			f.close(ctx)
			return err
		}
		line = bytes.TrimSpace(line)
		if len(line) == 0 {
			continue
		}
		if err := f.line(ctx, line); err != nil {
			f.close(ctx)
			return err
		}
	}
}

// timedOut reports whether err is a read that failed on its deadline.
func timedOut(err error) bool {
	var t interface{ Timeout() bool }
	return errors.As(err, &t) && t.Timeout()
}

// lineReader reads newline-ended lines of at most max bytes. Unlike
// bufio.Scanner, an error does not end it: a read that failed on its
// deadline keeps the part of the line read so far, and the next call reads
// on.
type lineReader struct {
	r   *bufio.Reader
	buf []byte
	max int
}

func newLineReader(in io.Reader, maxLen int) *lineReader {
	return &lineReader{r: bufio.NewReaderSize(in, scannerInitSize), max: maxLen}
}

// next returns the next line with its newline, or the last one without it
// at the end of the input.
func (l *lineReader) next() ([]byte, error) {
	for {
		chunk, err := l.r.ReadSlice('\n')
		l.buf = append(l.buf, chunk...)
		if len(l.buf) > l.max {
			l.buf = nil
			return nil, bufio.ErrTooLong
		}
		switch {
		case err == nil, errors.Is(err, io.EOF) && len(l.buf) > 0:
			line := l.buf
			l.buf = nil
			return line, nil
		case errors.Is(err, bufio.ErrBufferFull):
			continue
		default:
			return nil, err
		}
	}
}

// negotiate answers the hello request, and refuses every other request
// while the connection's shim is older than the engine serves. handled is
// true when line is done.
func (s *Server) negotiate(out io.Writer, line []byte, shim *Hello) (handled bool, err error) {
	engine := Hello{
		Protocol: ShimProtocol, Build: s.info.Version, MinShimProtocol: &s.minShim,
		OperatedBy: s.info.OperatedBy, PagesOrigin: s.info.PagesOrigin,
	}
	req, ok := RequestOf(line)
	if !ok {
		if line[0] == '[' && shim.Protocol < s.minShim {
			return refuseBatch(out, line, ShimTooOldMessage(*shim, engine, s.minShim))
		}
		return false, nil
	}
	if req.Method == HelloMethod {
		_ = json.Unmarshal(req.Params, shim) // malformed: stays version 0
		if shim.Protocol < s.minShim {
			return true, WriteError(out, req.ID, ErrCodeVersionMismatch, ShimTooOldMessage(*shim, engine, s.minShim))
		}
		return true, writeResponse(out, req.ID, engine, nil)
	}
	if shim.Protocol < s.minShim {
		return true, WriteError(out, req.ID, ErrCodeVersionMismatch, ShimTooOldMessage(*shim, engine, s.minShim))
	}
	return false, nil
}

// refuseBatch answers every request of the batch line with
// ErrCodeVersionMismatch, in one batch answer. handled is false for a line
// that holds no request it can read, which is refused as any other.
func refuseBatch(out io.Writer, line []byte, message string) (handled bool, err error) {
	var resps []Response
	for _, raw := range messagesOf(line) {
		msg, derr := jsonrpc.DecodeMessage(raw)
		if derr != nil {
			continue
		}
		if req, ok := msg.(*jsonrpc.Request); ok && req.IsCall() {
			resps = append(resps, Response{JSONRPC: jsonrpcVersion, ID: req.ID.Raw(), Error: &RPCError{Code: ErrCodeVersionMismatch, Message: message}})
		}
	}
	if len(resps) == 0 {
		return false, nil
	}
	return true, json.NewEncoder(out).Encode(resps)
}

// ServeLine answers one JSON-RPC message on out, on a session of its own
// that starts as if initialize had been answered, as a connection whose
// first message it is would (the MCP shim answers the lines the engine
// cannot).
func (s *Server) ServeLine(ctx context.Context, out io.Writer, line []byte) error {
	f := s.newFront(out, openGate{})
	f.sess, f.negotiates = nil, false
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return nil
	}
	err := f.line(ctx, line)
	f.close(ctx)
	return err
}

// call runs the tool, ending a panic with an INTERNAL error when OnPanic is
// set (CONTRACT.md, Crash reports).
func (s *Server) call(ctx context.Context, tool Tool, args json.RawMessage) (out any, err error) {
	if s.info.OnPanic != nil {
		defer func() {
			v := recover()
			if v == nil {
				return
			}
			out, err = nil, guidance.PanicError(s.info.OnPanic(tool.Name, v, debug.Stack()))
		}()
	}
	return tool.Call(budget.With(ctx), args)
}

// withDocsURL is te with docsUrl set from its code (on a copy: te may be
// shared).
func withDocsURL(te *toolresult.ToolError) *toolresult.ToolError {
	out := *te
	if out.DocsURL == "" && out.Code != "" {
		out.DocsURL = toolresult.DocsURL(out.Code)
	}
	return &out
}

// toolText is the text body of a tools/call result for v: its indented
// JSON.
func toolText(v any) string {
	text, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err.Error()
	}
	return string(text)
}

// errorResult is the tools/call result of te, for an answer the server
// writes itself.
func errorResult(te *toolresult.ToolError) map[string]any {
	return map[string]any{
		"content": []map[string]any{{"type": "text", "text": toolText(withDocsURL(te))}},
		"isError": true,
	}
}

// RequestOf decodes line as a request that wants an answer; ok is false
// for a notification or a line that is not a JSON-RPC message.
func RequestOf(line []byte) (req Request, ok bool) {
	if json.Unmarshal(line, &req) != nil {
		return Request{}, false
	}
	return req, req.ID != nil
}

// ErrCodeServer is the JSON-RPC server error code for a request the server
// could not answer (the shim, for one its engine took and dropped).
const ErrCodeServer = -32000

// ErrCodePeerRefused is the one line the engine writes, with a null id,
// before it closes a connection from an OS user other than the agent's
// (CONTRACT.md, Next steps, Startup failures). The shim answers the
// client's requests with its message.
const ErrCodePeerRefused = -32001

// WritePeerRefused writes the engine's refusal of a peer.
func WritePeerRefused(w io.Writer, message string) error {
	return WriteError(w, nil, ErrCodePeerRefused, message)
}

// PeerRefusal is the message of an engine's refusal line; "" for any other
// line.
func PeerRefusal(line []byte) string {
	var r struct {
		ID    any       `json:"id"`
		Error *RPCError `json:"error"`
	}
	if json.Unmarshal(line, &r) != nil || r.ID != nil || r.Error == nil || r.Error.Code != ErrCodePeerRefused {
		return ""
	}
	return r.Error.Message
}

// WriteToolError writes the tools/call answer for request id that carries
// te, with isError set.
func WriteToolError(w io.Writer, id any, te *toolresult.ToolError) error {
	return writeResponse(w, id, errorResult(te), nil)
}

// WriteError writes a JSON-RPC error answer for request id.
func WriteError(w io.Writer, id any, code int, message string) error {
	return writeResponse(w, id, nil, &RPCError{Code: code, Message: message})
}

func writeResponse(w io.Writer, id, result any, rpcErr *RPCError) error {
	return json.NewEncoder(w).Encode(Response{JSONRPC: jsonrpcVersion, ID: id, Result: result, Error: rpcErr})
}
