package mcpserver_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
)

// initialize and initialized open an MCP session.
const (
	initialize  = `{"jsonrpc":"2.0","id":"init","method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`
	initialized = `{"jsonrpc":"2.0","method":"notifications/initialized"}`
)

// serve runs one connection over lines and returns its answers in the order
// of the requests they answer, then the answers without an id.
func serve(t *testing.T, s *mcpserver.Server, lines ...string) []mcpserver.Response {
	t.Helper()
	var out bytes.Buffer
	require.NoError(t, s.Serve(context.Background(), strings.NewReader(strings.Join(lines, "\n")), &out))
	return inRequestOrder(t, lines, out.Bytes())
}

// session is serve on a session opened with initialize; the initialize
// answer is left out.
func session(t *testing.T, s *mcpserver.Server, lines ...string) []mcpserver.Response {
	t.Helper()
	resps := serve(t, s, append([]string{initialize, initialized}, lines...)...)
	require.NotEmpty(t, resps)
	require.Equal(t, "init", resps[0].ID, "the initialize answer comes first")
	return resps[1:]
}

func inRequestOrder(t *testing.T, lines []string, out []byte) []mcpserver.Response {
	t.Helper()
	byID := map[string]mcpserver.Response{}
	var noID []mcpserver.Response
	dec := json.NewDecoder(bytes.NewReader(out))
	for dec.More() {
		var r mcpserver.Response
		require.NoError(t, dec.Decode(&r))
		if r.ID == nil {
			noID = append(noID, r)
			continue
		}
		key := idKey(t, r.ID)
		_, dup := byID[key]
		require.False(t, dup, "one answer per id: %s", out)
		byID[key] = r
	}
	var resps []mcpserver.Response
	for _, l := range lines {
		var req struct {
			ID any `json:"id"`
		}
		if json.Unmarshal([]byte(l), &req) != nil || req.ID == nil {
			continue
		}
		if r, ok := byID[idKey(t, req.ID)]; ok {
			resps = append(resps, r)
			delete(byID, idKey(t, req.ID))
		}
	}
	require.Empty(t, byID, "every answer answers a request: %s", out)
	return append(resps, noID...)
}

func idKey(t *testing.T, id any) string {
	t.Helper()
	raw, err := json.Marshal(id)
	require.NoError(t, err)
	return string(raw)
}

// toolText is the text body of a tools/call result and its isError, which
// is false when the result leaves it out.
func toolText(t *testing.T, result any) (string, bool) {
	t.Helper()
	m, ok := result.(map[string]any)
	require.True(t, ok)
	content, ok := m["content"].([]any)
	require.True(t, ok)
	first, ok := content[0].(map[string]any)
	require.True(t, ok)
	text, ok := first["text"].(string)
	require.True(t, ok)
	isError, _ := m["isError"].(bool)
	return text, isError
}

func TestServeInitializeListAndCall(t *testing.T) {
	t.Parallel()
	echo := mcpserver.Tool{
		Name: "echo",
		Call: func(_ context.Context, args json.RawMessage) (any, error) {
			var a struct {
				Say string `json:"say"`
			}
			if err := json.Unmarshal(args, &a); err != nil {
				return nil, err
			}
			if a.Say == "" {
				return nil, &toolresult.ToolError{Code: "INVALID_ARGUMENT", Message: "say is required"}
			}
			return map[string]string{"said": a.Say}, nil
		},
	}
	fails := mcpserver.Tool{Name: "fails", Call: func(context.Context, json.RawMessage) (any, error) { return nil, errors.New("boom") }}
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt", Version: "test"}, echo, fails)

	resps := session(t, s,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"say":"hi"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo"}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"fails"}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"nope"}}`,
		`{"jsonrpc":"2.0","id":7,"method":"nope"}`,
		`not json`,
	)
	require.Len(t, resps, 7)

	list, ok := resps[0].Result.(map[string]any)
	require.True(t, ok)
	require.Len(t, list["tools"], 2)

	text, isError := toolText(t, resps[1].Result)
	require.False(t, isError)
	require.JSONEq(t, `{"said":"hi"}`, text)

	text, isError = toolText(t, resps[2].Result)
	require.True(t, isError)
	require.JSONEq(t, `{"code":"INVALID_ARGUMENT","message":"say is required","docsUrl":"https://docs.basaltvault.app/reference/errors/#invalid-argument"}`, text)

	text, isError = toolText(t, resps[3].Result)
	require.True(t, isError)
	require.JSONEq(t, `{"message":"boom"}`, text)

	require.NotNil(t, resps[4].Error, "an unknown tool")
	require.NotNil(t, resps[5].Error, "an unknown method")
	require.NotNil(t, resps[6].Error, "a line that is not JSON")
}

func TestNewServerRefusesDuplicateTools(t *testing.T) {
	t.Parallel()
	tool := mcpserver.Tool{Name: "x", Call: func(context.Context, json.RawMessage) (any, error) { return struct{}{}, nil }}
	require.Panics(t, func() { mcpserver.NewServer(mcpserver.Info{}, tool, tool) })
}

func TestDocsURLAnchorsTheCode(t *testing.T) {
	t.Parallel()
	require.Equal(t, "https://docs.basaltvault.app/reference/errors/#approval-required", toolresult.DocsURL("APPROVAL_REQUIRED"))
	require.Equal(t, "https://docs.basaltvault.app/reference/errors/#internal", toolresult.DocsURL("INTERNAL"))
}
