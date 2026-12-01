package mcpserver_test

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
)

func initializeAt(version string) string {
	return `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"` + version + `","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`
}

func resultMap(t *testing.T, r mcpserver.Response) map[string]any {
	t.Helper()
	require.Nil(t, r.Error)
	m, ok := r.Result.(map[string]any)
	require.True(t, ok, "%v", r.Result)
	return m
}

func TestInitializeAnswersTheRequestedSupportedVersion(t *testing.T) {
	t.Parallel()
	for _, v := range []string{"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"} {
		s := mcpserver.NewServer(mcpserver.Info{Name: "basalt", Version: "test", Instructions: "do it"})
		resps := serve(t, s, initializeAt(v))
		require.Len(t, resps, 1)
		res := resultMap(t, resps[0])
		require.Equal(t, v, res["protocolVersion"])
		require.Equal(t, map[string]any{"name": "basalt", "version": "test"}, res["serverInfo"])
		require.Equal(t, "do it", res["instructions"])
	}
}

func TestInitializeAnswersTheLatestLegacyVersionForAnUnknownOne(t *testing.T) {
	t.Parallel()
	for _, v := range []string{"1999-01-01", "2099-01-01", "", "2026-07-28"} {
		s := mcpserver.NewServer(mcpserver.Info{Name: "basalt", Version: "test"})
		resps := serve(t, s, initializeAt(v))
		require.Len(t, resps, 1)
		require.Equal(t, "2025-11-25", resultMap(t, resps[0])["protocolVersion"], v)
	}
}

func noop(context.Context, json.RawMessage) (any, error) { return map[string]string{}, nil }

func TestToolsListKeepsTheHandWrittenSchema(t *testing.T) {
	t.Parallel()
	schema := map[string]any{
		"type":                 "object",
		"additionalProperties": false,
		"properties":           map[string]any{"say": map[string]any{"type": "string", "maxLength": float64(5)}},
		"required":             []any{"say"},
	}
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"},
		mcpserver.Tool{Name: "zeta", Description: "Z.", InputSchema: schema, Call: noop},
		mcpserver.Tool{Name: "alpha", Description: "A.", Call: noop},
	)
	resps := session(t, s, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
	require.Len(t, resps, 1)
	tools, ok := resultMap(t, resps[0])["tools"].([]any)
	require.True(t, ok)
	require.Len(t, tools, 2)
	alpha, ok := tools[0].(map[string]any)
	require.True(t, ok)
	zeta, ok := tools[1].(map[string]any)
	require.True(t, ok)
	require.Equal(t, "alpha", alpha["name"], "sorted by name")
	require.Equal(t, map[string]any{"type": "object"}, alpha["inputSchema"], "a tool without a schema takes any object")
	require.Equal(t, "zeta", zeta["name"])
	require.Equal(t, "Z.", zeta["description"])
	require.Equal(t, schema, zeta["inputSchema"])
}

func TestAToolResultKeepsItsTextBody(t *testing.T) {
	t.Parallel()
	value := map[string]any{"rows": []any{map[string]any{"id": 1, "name": "<a&b>"}}, "personMessage": "ok"}
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, mcpserver.Tool{Name: "q", Call: func(context.Context, json.RawMessage) (any, error) {
		return value, nil
	}})
	resps := session(t, s, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"q","arguments":{}}}`)
	require.Len(t, resps, 1)
	res := resultMap(t, resps[0])
	_, has := res["isError"]
	require.False(t, has, "a successful result leaves isError out")
	want, err := json.MarshalIndent(value, "", "  ")
	require.NoError(t, err)
	text, _ := toolText(t, res)
	require.Equal(t, string(want), text)
}

func TestAToolErrorKeepsItsCodeAndDocsURL(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, mcpserver.Tool{Name: "w", Call: func(context.Context, json.RawMessage) (any, error) {
		return nil, &toolresult.ToolError{Code: "APPROVAL_REQUIRED", Message: "held"}
	}})
	resps := session(t, s, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"w"}}`)
	require.Len(t, resps, 1)
	text, isError := toolText(t, resultMap(t, resps[0]))
	require.True(t, isError)
	require.JSONEq(t, `{"code":"APPROVAL_REQUIRED","message":"held","docsUrl":"https://docs.basaltvault.app/reference/errors/#approval-required"}`, text)
}

func TestTheMetaReachesTheTool(t *testing.T) {
	t.Parallel()
	seen := make(chan json.RawMessage, 2)
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, mcpserver.Tool{Name: "echo", Call: func(ctx context.Context, _ json.RawMessage) (any, error) {
		seen <- mcpserver.Meta(ctx)
		return map[string]string{}, nil
	}})
	session(t, s, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{},"_meta":{"k":"v"}}}`)
	require.JSONEq(t, `{"k":"v"}`, string(<-seen))
	session(t, s, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{}}}`)
	require.Nil(t, <-seen, "a call without _meta carries none")
	session(t, s, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{},"_meta":{}}}`)
	require.JSONEq(t, `{}`, string(<-seen), "an empty _meta reaches the tool as one")
}

func TestHelloIsAnsweredBeforeTheSDK(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt", Version: "engine"}, mcpserver.Tool{Name: "q", Call: noop})
	var out bytes.Buffer
	in := string(mcpserver.HelloLine("shim")) + initialize + "\n" + initialized + "\n" +
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"q"}}` + "\n"
	require.NoError(t, s.Serve(context.Background(), strings.NewReader(in), &out))
	first, _, _ := bytes.Cut(out.Bytes(), []byte("\n"))
	h, known, ok := mcpserver.HelloAnswer(first)
	require.True(t, ok && known, out.String())
	require.Equal(t, "engine", h.Build)
	resps := inRequestOrder(t, []string{initialize, `{"id":2}`}, bytes.TrimPrefix(out.Bytes(), append(first, '\n')))
	require.Len(t, resps, 2)
	require.Nil(t, resps[1].Error)
}

func TestAnOldShimIsRefused(t *testing.T) {
	t.Parallel()
	ran := false
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt", Version: "engine"}, mcpserver.Tool{Name: "q", Call: func(context.Context, json.RawMessage) (any, error) {
		ran = true
		return map[string]string{}, nil
	}}).WithMinShimProtocol(mcpserver.ShimProtocol + 1)
	resps := serve(t, s, strings.TrimSpace(string(mcpserver.HelloLine("old"))), initialize,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"q"}}`)
	require.Len(t, resps, 3)
	for _, r := range resps {
		require.NotNil(t, r.Error)
		require.Equal(t, mcpserver.ErrCodeVersionMismatch, r.Error.Code)
		require.Contains(t, r.Error.Message, "too old")
	}
	require.False(t, ran)
}

func TestAMethodBesideMCPIsAnsweredByTheFront(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}).WithMethods(map[string]mcpserver.MethodFunc{
		mcpserver.MethodPluginUploadBegin: func(_ context.Context, params json.RawMessage) (any, error) {
			return map[string]json.RawMessage{"got": params}, nil
		},
		mcpserver.MethodPluginUploadPart: func(context.Context, json.RawMessage) (any, error) {
			return nil, &toolresult.ToolError{Code: "INVALID_ARGUMENT", Message: "bad part"}
		},
	})
	resps := serve(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"dev.basaltdb/pluginUploadBegin","params":{"name":"p"}}`,
		`{"jsonrpc":"2.0","id":2,"method":"dev.basaltdb/pluginUploadPart","params":{}}`,
	)
	require.Len(t, resps, 2)
	require.JSONEq(t, `{"got":{"name":"p"}}`, mustJSON(t, resultMap(t, resps[0])))
	require.NotNil(t, resps[1].Error)
	require.Equal(t, mcpserver.ErrCodeServer, resps[1].Error.Code)
	require.NotNil(t, resps[1].Error.Data)
	require.Equal(t, "INVALID_ARGUMENT", resps[1].Error.Data.Code)
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	return string(raw)
}

func TestAnUnknownToolIsInvalidParams(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, mcpserver.Tool{Name: "q", Call: noop})
	resps := session(t, s, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"nope"}}`)
	require.Len(t, resps, 1)
	require.NotNil(t, resps[0].Error)
	require.Equal(t, -32602, resps[0].Error.Code)
}

func TestALineOverTheCapEndsTheConnection(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, mcpserver.Tool{Name: "q", Call: noop})
	big := `{"jsonrpc":"2.0","id":3,"method":"ping","params":{"pad":"` + strings.Repeat("x", mcpserver.MaxMessageBytes) + `"}}`
	in := initialize + "\n" + initialized + "\n" + `{"jsonrpc":"2.0","id":2,"method":"ping"}` + "\n" + big + "\n" +
		`{"jsonrpc":"2.0","id":4,"method":"ping"}` + "\n"
	var out bytes.Buffer
	err := s.Serve(context.Background(), strings.NewReader(in), &out)
	require.ErrorIs(t, err, bufio.ErrTooLong)
	resps := inRequestOrder(t, []string{initialize, `{"id":2}`}, out.Bytes())
	require.Len(t, resps, 2, "what came before the long line is answered, nothing after it: %s", out.String())
}

func TestALineThatIsNotJSONIsAParseError(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"})
	resps := session(t, s, `not json`, `{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	require.Len(t, resps, 2)
	require.Nil(t, resps[0].Error, "the session goes on")
	require.Nil(t, resps[1].ID)
	require.Equal(t, -32700, resps[1].Error.Code)
}

// A line that is JSON but not a message the SDK reads would end its
// session; the front answers it instead, and the session goes on.
func TestALineTheSDKCannotReadIsAnInvalidRequest(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"})
	resps := session(t, s,
		`{"id":5,"method":"ping"}`,
		`[{"jsonrpc":"2.0","id":6,"method":"ping"}]`,
		`{"jsonrpc":"2.0","method":"notifications/x","params":7}`,
		`{"jsonrpc":"2.0","id":7,"method":"ping"}`,
		`{}`,
	)
	require.Len(t, resps, 4)
	require.Equal(t, -32600, resps[0].Error.Code, "no jsonrpc member")
	require.Nil(t, resps[1].Error, "the session goes on")
	require.Equal(t, -32600, resps[2].Error.Code, "a batch on 2025-06-18")
	require.Nil(t, resps[2].ID)
	require.Equal(t, -32600, resps[3].Error.Code, "an empty object")
}

func TestServeLineAnswersACallWithoutInitialize(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, mcpserver.Tool{Name: "q", Call: func(context.Context, json.RawMessage) (any, error) {
		return map[string]string{"a": "b"}, nil
	}})
	var out bytes.Buffer
	require.NoError(t, s.ServeLine(context.Background(), &out, []byte(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"q"}}`)))
	resps := inRequestOrder(t, []string{`{"id":2}`}, out.Bytes())
	require.Len(t, resps, 1)
	text, isError := toolText(t, resultMap(t, resps[0]))
	require.False(t, isError)
	require.JSONEq(t, `{"a":"b"}`, text)

	out.Reset()
	require.NoError(t, s.ServeLine(context.Background(), &out, []byte(initializeAt("2025-06-18"))))
	require.Equal(t, "2025-06-18", resultMap(t, inRequestOrder(t, []string{`{"id":1}`}, out.Bytes())[0])["protocolVersion"])
}

func answersAB(context.Context, json.RawMessage) (any, error) {
	return map[string]string{"a": "b"}, nil
}

// requireAB checks that r is the successful result of answersAB.
func requireAB(t *testing.T, r mcpserver.Response) map[string]any {
	t.Helper()
	res := resultMap(t, r)
	text, isError := toolText(t, res)
	require.False(t, isError)
	require.JSONEq(t, `{"a":"b"}`, text)
	return res
}

// The shim forwards the client's next request to an engine that restarted
// without sending initialize again: the connection is served all the same.
func TestAToolCallWithoutInitializeIsServed(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, mcpserver.Tool{Name: "q", Call: answersAB})
	call := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"q"}}`
	for _, lines := range [][]string{
		{call},
		{strings.TrimSpace(string(mcpserver.HelloLine("shim"))), call}, // as the shim reconnects
	} {
		resps := serve(t, s, lines...)
		require.Len(t, resps, len(lines), "no -32600 for the missing initialize")
		requireAB(t, resps[len(resps)-1])
	}
}

// The engine restarts between initialize and notifications/initialized:
// the new engine reads the notification first, and the call after it is
// served.
func TestANotificationFirstConnectionIsPreFilled(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, mcpserver.Tool{Name: "q", Call: answersAB})
	resps := serve(t, s, initialized, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"q"}}`)
	require.Len(t, resps, 1)
	requireAB(t, resps[0])
}

// A 2026-07-28 request carries its version in _meta and needs no
// initialize: it is served as 2026-07-28, whose results carry resultType,
// not as the 2025-11-25 of a pre-filled session. That the front does not
// pre-fill it is TestNeedsPreFillDecidesByTheFirstLine.
func TestANewProtocolRequestIsNotPreFilled(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt", Version: "v"}, mcpserver.Tool{Name: "q", Call: answersAB})
	resps := serve(t, s, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"q","arguments":{},"_meta":{`+
		`"io.modelcontextprotocol/protocolVersion":"2026-07-28",`+
		`"io.modelcontextprotocol/clientInfo":{"name":"c","version":"1"},`+
		`"io.modelcontextprotocol/clientCapabilities":{}}}}`)
	require.Len(t, resps, 1)
	res := requireAB(t, resps[0])
	require.Equal(t, "complete", res["resultType"], "served as 2026-07-28")

	// The same call without the _meta version is a pre-filled 2025-11-25
	// session, which leaves resultType out.
	resps = serve(t, s, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"q"}}`)
	require.Len(t, resps, 1)
	_, has := requireAB(t, resps[0])["resultType"]
	require.False(t, has)
}
