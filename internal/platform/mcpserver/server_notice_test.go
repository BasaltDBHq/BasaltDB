package mcpserver_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
)

func TestNoticeOncePerConnectionAndNotOnErrors(t *testing.T) {
	t.Parallel()
	notice := "WARNING: x"
	srv := mcpserver.NewServer(mcpserver.Info{Name: "t", Notice: func() string { return notice }},
		mcpserver.Tool{Name: "ok", Call: func(context.Context, json.RawMessage) (any, error) { return map[string]string{"a": "b"}, nil }},
		mcpserver.Tool{Name: "bad", Call: func(context.Context, json.RawMessage) (any, error) {
			return nil, &toolresult.ToolError{Code: "X", Message: "m"}
		}},
	)
	call := func(id int, name string) string {
		return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q}}`, id, name)
	}
	noticed := func(resps []mcpserver.Response) []bool {
		got := make([]bool, 0, len(resps))
		for _, r := range resps {
			m, ok := r.Result.(map[string]any)
			require.True(t, ok)
			content, ok := m["content"].([]any)
			require.True(t, ok)
			got = append(got, strings.Contains(fmt.Sprint(content), notice) && len(content) == 2)
		}
		return got
	}
	got := noticed(session(t, srv, call(1, "bad"), call(2, "ok"), call(3, "ok")))
	require.False(t, got[0], "never on an error")
	require.True(t, got[1] != got[2], "exactly one successful result carries it: %v", got)
	// A new connection is a new session.
	require.Equal(t, []bool{true}, noticed(session(t, srv, call(1, "ok"))))
	notice = ""
	require.Equal(t, []bool{false}, noticed(session(t, srv, call(1, "ok"))))
}
