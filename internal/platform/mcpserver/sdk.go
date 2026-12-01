package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
)

// sdkServer is the go-sdk server of one connection: the tools with their
// hand-written schemas, the restart gate and the update notice. It
// advertises only {"tools":{}}: the tool list never changes, so a
// subscriptions/listen for tool-list changes is agreed to nothing and
// answered at once instead of holding the gate, and the engine sends no
// MCP logs.
func (s *Server) sdkServer(sess *session, gate Gate) *mcp.Server {
	srv := mcp.NewServer(
		&mcp.Implementation{Name: s.info.Name, Version: s.info.Version},
		&mcp.ServerOptions{
			Instructions: s.info.Instructions,
			Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{}},
		},
	)
	for _, t := range s.tools {
		schema := t.InputSchema
		if schema == nil {
			schema = map[string]any{"type": "object"}
		}
		srv.AddTool(&mcp.Tool{Name: t.Name, Description: t.Description, InputSchema: schema}, s.toolHandler(t))
	}
	srv.AddReceivingMiddleware(gated(gate), s.noticed(sess))
	return srv
}

// toolHandler runs t for one tools/call and maps its outcome to the result
// the tool has always given: one text item holding the indented JSON of
// its value, or of its error with isError set. It never returns a Go error.
func (s *Server) toolHandler(t Tool) mcp.ToolHandler {
	return func(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args := req.Params.Arguments
		if len(args) == 0 {
			args = json.RawMessage(`{}`)
		}
		var meta json.RawMessage
		if req.Params.Meta != nil {
			meta, _ = json.Marshal(req.Params.Meta) // decoded from JSON, so it encodes
		}
		// One result budget for every read the call makes (CONTRACT.md,
		// QUERY_TIMEOUT SIZE_LIMIT).
		out, err := s.call(withMeta(ctx, meta), t, args)
		if err == nil {
			return textResult(out, false), nil
		}
		var te *toolresult.ToolError
		if errors.As(err, &te) {
			return textResult(withDocsURL(te), true), nil
		}
		return textResult(map[string]string{"message": err.Error()}, true), nil
	}
}

func textResult(v any, isError bool) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: toolText(v)}}, IsError: isError}
}

// gated admits every request (not a notification) through gate: a refused
// one is answered with ErrCodeRestarting and not run.
func gated(gate Gate) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			if strings.HasPrefix(method, "notifications/") {
				return next(ctx, method, req)
			}
			if !gate.Begin() {
				return nil, &jsonrpc.Error{Code: ErrCodeRestarting, Message: RestartingMessage}
			}
			defer gate.End()
			return next(ctx, method, req)
		}
	}
}

// noticed appends the server's notice to the connection's first successful
// tool result.
func (s *Server) noticed(sess *session) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (mcp.Result, error) {
			res, err := next(ctx, method, req)
			if method != "tools/call" || s.info.Notice == nil || sess == nil {
				return res, err
			}
			r, ok := res.(*mcp.CallToolResult)
			if !ok || r == nil || r.IsError {
				return res, err
			}
			text := s.info.Notice()
			if text == "" || !sess.noticed.CompareAndSwap(false, true) {
				return res, err
			}
			r.Content = append(r.Content, &mcp.TextContent{Text: text})
			return res, err
		}
	}
}
