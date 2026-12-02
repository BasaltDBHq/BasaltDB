package pluginmcp

import (
	"context"
	"encoding/base64"
	"encoding/json"

	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
	"github.com/basaltdbhq/basaltdb/internal/plugin"
)

// Uploads are the engine's upload calls for caller: they take the plugin
// files basalt mcp uploads over the agent's own socket (CONTRACT.md, MCP
// tools, request_plugin), each error as the tool error the shim answers.
func Uploads(r *plugin.Requests, caller string, served func() error) mcpserver.Uploads {
	return uploads{r: r, caller: caller, served: served}
}

type uploads struct {
	r      *plugin.Requests
	caller string
	served func() error
}

func (u uploads) Begin(ctx context.Context) (string, int, error) {
	out, err := u.r.UploadBegin(ctx, u.caller, u.served)
	if err != nil {
		return "", 0, plugin.UploadError(err)
	}
	return out.UploadID.String(), out.MaxPartBytes, nil
}

func (u uploads) Part(ctx context.Context, uploadID, path string, offset int64, data []byte) (string, int64, error) {
	// The service decodes a part's parameters strictly, as JSON; an id that
	// is not a UUID is refused there.
	raw, err := json.Marshal(map[string]any{"uploadId": uploadID, "path": path, "offset": offset, "data": base64.RawURLEncoding.EncodeToString(data)})
	if err != nil {
		return "", 0, plugin.UploadError(err)
	}
	out, err := u.r.UploadPart(ctx, u.caller, u.served, raw)
	if err != nil {
		return "", 0, plugin.UploadError(err)
	}
	return out.Path, out.Size, nil
}
