package shim

import (
	"context"
	"encoding/json"
	"maps"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	agentlinkv1 "github.com/basaltdbhq/basaltdb/api/agentlink/proto/basalt/agentlink/v1"
	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
)

// toolRequestPlugin is the one tool whose call the shim touches: it reads
// the plugin folder the call names and hands the engine the upload
// (CONTRACT.md, MCP tools, request_plugin). The engine never opens the
// agent's path itself.
const toolRequestPlugin = "request_plugin"

// PluginUploader reads the plugin folder source as this process's OS user
// and uploads it to the engine. It returns ErrNoUploads when the engine
// takes none, and a *toolresult.ToolError for an answer the agent gets as it is.
type PluginUploader func(ctx context.Context, source string) (mcpserver.PluginUpload, error)

// prepare is the call as the engine gets it: for a request_plugin call, any
// upload the client named in _meta is removed, and with source the shim's
// own upload is added, when the engine said a person operates it and gave
// its local pages. answered is set when the shim answers the call itself
// (the folder could not be read or uploaded): nothing is sent.
func (r *relay) prepare(ctx context.Context, eng *agentlinkv1.HelloResponse, name string, args json.RawMessage, meta mcp.Meta) (msg *agentlinkv1.CallToolRequest, answered *mcp.CallToolResult) {
	msg = &agentlinkv1.CallToolRequest{Name: name, ArgumentsJson: args}
	m := maps.Clone(meta)
	if m == nil {
		m = mcp.Meta{} // a client may send no _meta; the upload is added below
	}
	if name == toolRequestPlugin {
		delete(m, mcpserver.MetaPluginUpload)
		var a struct {
			Source string `json:"source"`
		}
		_ = json.Unmarshal(args, &a)
		if a.Source != "" && r.upload != nil && r.uploadAllowed != nil && r.uploadAllowed(eng.GetOperatedBy(), eng.GetPagesOrigin()) {
			up, err := r.upload(ctx, a.Source)
			var te *toolresult.ToolError
			switch {
			case err == nil:
				m[mcpserver.MetaPluginUpload] = up
			case asToolError(err, &te):
				return nil, textResult(mcpserver.ErrorText(te), true)
			}
			// Any other error (the engine takes no uploads): send without
			// one, and the engine says why it cannot take the plugin.
		}
	}
	if len(m) > 0 {
		if raw, err := json.Marshal(m); err == nil {
			msg.MetaJson = raw
		}
	}
	return msg, nil
}

func asToolError(err error, te **toolresult.ToolError) bool {
	t, ok := err.(*toolresult.ToolError) //nolint:errorlint // the uploader returns it unwrapped
	if ok {
		*te = t
	}
	return ok
}
