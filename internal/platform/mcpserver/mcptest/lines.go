package mcptest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"

	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
)

// The first read buffer and the longest line Serve reads.
const (
	firstBuffer = 64 << 10
	maxLine     = 16 << 20
)

// Serve answers each JSON-RPC line of in on out from srv's tools, as an MCP
// client sees them through basalt mcp: tools/list and tools/call (each
// result one text item and isError), and initialize. It is a test driver
// for the engine's tools, not the MCP server the shim runs.
func Serve(ctx context.Context, srv *mcpserver.Server, in io.Reader, out io.Writer) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, firstBuffer), maxLine)
	for sc.Scan() {
		if line := bytes.TrimSpace(sc.Bytes()); len(line) > 0 {
			if err := ServeLine(ctx, srv, out, line); err != nil {
				return err
			}
		}
	}
	return sc.Err()
}

// ServeLine answers one JSON-RPC line as Serve does.
func ServeLine(ctx context.Context, srv *mcpserver.Server, out io.Writer, line []byte) error {
	var req struct {
		ID     any             `json:"id"`
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}
	if json.Unmarshal(bytes.TrimSpace(line), &req) != nil {
		return write(out, nil, nil, rpcError(-32700, "parse error"))
	}
	if req.ID == nil {
		return nil
	}
	switch req.Method {
	case "initialize":
		return write(out, req.ID, map[string]any{
			"protocolVersion": "2025-06-18", "capabilities": map[string]any{"tools": map[string]any{}},
			"serverInfo": map[string]string{"name": "basalt", "version": "test"},
		}, nil)
	case "tools/list":
		var tools []map[string]any
		for _, t := range srv.Tools() {
			tools = append(tools, map[string]any{"name": t.Name, "description": t.Description, "inputSchema": t.InputSchema})
		}
		return write(out, req.ID, map[string]any{"tools": tools}, nil)
	case "tools/call":
		var p struct {
			Name      string          `json:"name"`
			Arguments json.RawMessage `json:"arguments"`
			Meta      json.RawMessage `json:"_meta"`
		}
		_ = json.Unmarshal(req.Params, &p)
		tool, ok := srv.Lookup(p.Name)
		if !ok {
			return write(out, req.ID, nil, rpcError(-32601, "unknown tool: "+p.Name))
		}
		text, isError := mcpserver.Call(ctx, tool, p.Arguments, p.Meta, nil)
		return write(out, req.ID, map[string]any{"content": []map[string]any{{"type": "text", "text": text}}, "isError": isError}, nil)
	}
	return write(out, req.ID, nil, rpcError(-32601, "method not found: "+req.Method))
}

func write(out io.Writer, id, result, rpcErr any) error {
	msg := map[string]any{"jsonrpc": "2.0", "id": id}
	if rpcErr != nil {
		msg["error"] = rpcErr
	} else {
		msg["result"] = result
	}
	return json.NewEncoder(out).Encode(msg)
}

func rpcError(code int, message string) map[string]any {
	return map[string]any{"code": code, "message": message}
}
