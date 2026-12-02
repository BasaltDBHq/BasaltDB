//go:build linux || darwin

package shim_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
	"github.com/basaltdbhq/basaltdb/internal/platform/shim"
)

func okTool() mcpserver.Tool {
	return mcpserver.Tool{Name: "ok", Call: func(context.Context, json.RawMessage) (any, error) { return map[string]string{"a": "b"}, nil }}
}

func texts(t *testing.T, c *client, tool string) []string {
	t.Helper()
	res, err := c.cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: map[string]any{}})
	require.NoError(t, err)
	out := make([]string, 0, len(res.Content))
	for _, item := range res.Content {
		out = append(out, item.(*mcp.TextContent).Text)
	}
	return out
}

// The engine's notice is added to the first successful result of a
// basalt mcp session, never to an error, and a new session gets it again.
func TestTheNoticeIsShownOncePerSession(t *testing.T) {
	t.Parallel()
	socket := filepath.Join(socketDir(t), "bot.sock")
	var notice atomic.Value
	notice.Store("WARNING: x")
	serveEngine(t, socket, mcpserver.NewServer(mcpserver.Info{Version: "engine", Notice: func() string { return notice.Load().(string) }},
		okTool(),
		mcpserver.Tool{Name: "bad", Call: func(context.Context, json.RawMessage) (any, error) {
			return nil, &toolresult.ToolError{Code: "X", Message: "m"}
		}},
	))
	c, _ := startShim(t, socket)
	require.Len(t, texts(t, c, "bad"), 1)
	got := texts(t, c, "ok")
	require.Len(t, got, 2)
	require.Equal(t, "WARNING: x", got[1])
	require.Len(t, texts(t, c, "ok"), 1)

	again, _ := startShim(t, socket)
	require.Equal(t, "WARNING: x", texts(t, again, "ok")[1])
	notice.Store("")
	quiet, _ := startShim(t, socket)
	require.Len(t, texts(t, quiet, "ok"), 1)
}

// A tool that panics in the engine is answered INTERNAL over the link with
// the error and report ids, and the engine goes on serving.
func TestAToolPanicIsAnsweredInternal(t *testing.T) {
	t.Parallel()
	socket := filepath.Join(socketDir(t), "bot.sock")
	var gotTool string
	serveEngine(t, socket, mcpserver.NewServer(mcpserver.Info{Version: "engine", OnPanic: func(tool string, _ any, _ []byte) (string, string) {
		gotTool = tool
		return "error-id-1", "report-id-1"
	}}, okTool(), mcpserver.Tool{Name: "boom", Call: func(context.Context, json.RawMessage) (any, error) {
		panic("row value: alice@example.com")
	}}))
	c, _ := startShim(t, socket)
	body, isError := c.call(t, "boom")
	require.True(t, isError)
	require.Equal(t, "boom", gotTool)
	require.Equal(t, "INTERNAL", body["code"])
	require.Equal(t, "error-id-1", body["errorId"])
	require.Contains(t, body["personMessage"], "report-id-1")
	require.NotContains(t, texts(t, c, "boom")[0], "alice@example.com")
	body, isError = c.call(t, "ok")
	require.False(t, isError)
	require.Equal(t, "b", body["a"])
}

// When basalt mcp cannot read the plugin folder request_plugin names, the
// call is answered with the uploader's tool error and never reaches the
// engine's tool.
func TestAnUploadRefusalAnswersTheCall(t *testing.T) {
	t.Parallel()
	socket := filepath.Join(socketDir(t), "bot.sock")
	var runs atomic.Int32
	serveEngine(t, socket, mcpserver.NewServer(mcpserver.Info{Version: "engine"}, mcpserver.Tool{
		Name: "request_plugin", Call: func(context.Context, json.RawMessage) (any, error) { runs.Add(1); return map[string]string{}, nil },
	}))
	c, _ := startShimWith(t, socket, shim.Options{
		ReconnectWait: -1,
		UploadAllowed: func(string, string) bool { return true },
		UploadPlugin: func(context.Context, string) (mcpserver.PluginUpload, error) {
			return mcpserver.PluginUpload{}, &toolresult.ToolError{Code: "INVALID_ARGUMENT", Reason: "BAD_FOLDER", Message: "no manifest"}
		},
	})
	res, err := c.cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "request_plugin", Arguments: map[string]any{"source": "/nowhere"}})
	require.NoError(t, err)
	require.True(t, res.IsError)
	var body map[string]any
	require.NoError(t, json.Unmarshal([]byte(res.Content[0].(*mcp.TextContent).Text), &body))
	require.Equal(t, "INVALID_ARGUMENT", body["code"])
	require.Equal(t, "no manifest", body["message"])
	require.NotEmpty(t, body["docsUrl"])
	require.Zero(t, runs.Load())
}
