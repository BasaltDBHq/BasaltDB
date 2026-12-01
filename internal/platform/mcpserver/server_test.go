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

func serve(t *testing.T, s *mcpserver.Server, lines ...string) []mcpserver.Response {
	t.Helper()
	var out bytes.Buffer
	require.NoError(t, s.Serve(context.Background(), strings.NewReader(strings.Join(lines, "\n")), &out))
	var resps []mcpserver.Response
	dec := json.NewDecoder(&out)
	for dec.More() {
		var r mcpserver.Response
		require.NoError(t, dec.Decode(&r))
		resps = append(resps, r)
	}
	return resps
}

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
	isError, ok := m["isError"].(bool)
	require.True(t, ok)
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

	resps := serve(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"echo","arguments":{"say":"hi"}}}`,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"echo"}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"fails"}}`,
		`{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"nope"}}`,
		`{"jsonrpc":"2.0","id":7,"method":"nope"}`,
		`not json`,
	)
	require.Len(t, resps, 8)

	initRes, ok := resps[0].Result.(map[string]any)
	require.True(t, ok)
	require.Equal(t, "2025-06-18", initRes["protocolVersion"])

	list, ok := resps[1].Result.(map[string]any)
	require.True(t, ok)
	require.Len(t, list["tools"], 2)

	text, isError := toolText(t, resps[2].Result)
	require.False(t, isError)
	require.JSONEq(t, `{"said":"hi"}`, text)

	text, isError = toolText(t, resps[3].Result)
	require.True(t, isError)
	require.JSONEq(t, `{"code":"INVALID_ARGUMENT","message":"say is required","docsUrl":"https://docs.basaltvault.app/reference/errors/#invalid-argument"}`, text)

	text, isError = toolText(t, resps[4].Result)
	require.True(t, isError)
	require.JSONEq(t, `{"message":"boom"}`, text)

	require.NotNil(t, resps[5].Error)
	require.NotNil(t, resps[6].Error)
	require.NotNil(t, resps[7].Error)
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

func TestInitializeNegotiatesTheProtocolVersion(t *testing.T) {
	const latest = "2025-11-25"
	tests := []struct {
		name   string
		params string
		want   string
	}{
		{name: "oldest supported", params: `{"protocolVersion":"2024-11-05"}`, want: "2024-11-05"},
		{name: "supported", params: `{"protocolVersion":"2025-03-26"}`, want: "2025-03-26"},
		{name: "supported newer", params: `{"protocolVersion":"2025-06-18"}`, want: "2025-06-18"},
		{name: "latest", params: `{"protocolVersion":"2025-11-25"}`, want: latest},
		{name: "unsupported past", params: `{"protocolVersion":"1999-01-01"}`, want: latest},
		{name: "unsupported future", params: `{"protocolVersion":"2099-01-01"}`, want: latest},
		{name: "empty", params: `{"protocolVersion":""}`, want: latest},
		{name: "missing", params: `{}`, want: latest},
		{name: "no params", params: `null`, want: latest},
		{name: "malformed type", params: `{"protocolVersion":20250618}`, want: latest},
		{name: "malformed params", params: `"2025-06-18"`, want: latest},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := mcpserver.NewServer(mcpserver.Info{Name: "basalt", Version: "test"})
			resps := serve(t, s, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":`+tt.params+`}`)
			require.Len(t, resps, 1)
			res, ok := resps[0].Result.(map[string]any)
			require.True(t, ok)
			require.Equal(t, tt.want, res["protocolVersion"])
		})
	}
}
