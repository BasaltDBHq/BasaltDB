package shim

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"

	agentlinkv1 "github.com/basaltdbhq/basaltdb/api/agentlink/proto/basalt/agentlink/v1"
	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
)

// A client that sends no _meta (a nil map) still gets the shim's upload
// added to the call: prepare must not write into a nil map.
func TestPrepareRequestPluginWithSourceAndNoMetaCarriesTheUpload(t *testing.T) {
	t.Parallel()
	r := &relay{
		upload: func(context.Context, string) (mcpserver.PluginUpload, error) {
			return mcpserver.PluginUpload{UploadID: "0193a4c2-7d1e-7c3a-9f00-0000000000f6", Name: "local-ner"}, nil
		},
		uploadAllowed: func(string, string) bool { return true },
	}
	args := json.RawMessage(`{"source":"/home/me/local-ner"}`)

	var msg *agentlinkv1.CallToolRequest
	var answered *mcp.CallToolResult
	require.NotPanics(t, func() {
		msg, answered = r.prepare(context.Background(), &agentlinkv1.HelloResponse{}, toolRequestPlugin, args, nil)
	})
	require.Nil(t, answered)
	var m map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(msg.GetMetaJson(), &m))
	require.JSONEq(t, `{"uploadId":"0193a4c2-7d1e-7c3a-9f00-0000000000f6","name":"local-ner"}`, string(m[mcpserver.MetaPluginUpload]))
}

// With no upload and no _meta, no MetaJson is sent.
func TestPrepareWithNoMetaAndNoUploadSendsNoMeta(t *testing.T) {
	t.Parallel()
	r := &relay{}
	msg, answered := r.prepare(context.Background(), &agentlinkv1.HelloResponse{}, toolRequestPlugin, json.RawMessage(`{}`), nil)
	require.Nil(t, answered)
	require.Empty(t, msg.GetMetaJson())
}
