package mcpserver_test

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
)

// countingGate admits the first open requests and counts what it saw.
type countingGate struct {
	mu          sync.Mutex
	open        int
	begun, ends int
}

func (g *countingGate) Begin() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.begun++
	return g.begun <= g.open
}

func (g *countingGate) End() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.ends++
}

func TestAGatedServerAnswersRefusedRequestsAsNotRun(t *testing.T) {
	t.Parallel()
	var ran atomic.Int32
	write := mcpserver.Tool{Name: "write", Call: func(context.Context, json.RawMessage) (any, error) {
		ran.Add(1)
		return map[string]string{"ok": "yes"}, nil
	}}
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt", Version: "test"}, write)
	// The initialize and the first call are admitted, the second call is not.
	g := &countingGate{open: 2}
	in := strings.Join([]string{
		`{"jsonrpc":"2.0","id":"basalt-hello","method":"basalt/hello","params":{"protocol":1}}`,
		initialize,
		initialized,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"write"}}`,
	}, "\n") + "\n"
	var out bytes.Buffer
	require.NoError(t, s.ServeGated(context.Background(), strings.NewReader(in+`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"write"}}`), &out, g))

	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	require.Len(t, lines, 4, "hello, initialize, the run call and the refused one: %s", out.String())
	require.Contains(t, lines[0], `"minShimProtocol"`, "the hello is not gated")
	var refused string
	for _, l := range lines[1:] {
		if strings.Contains(l, `"id":1,`) {
			require.Contains(t, l, `"id":1,"result"`)
		}
		if strings.Contains(l, `"id":2,`) {
			refused = l
		}
	}
	id, ok := mcpserver.Restarting([]byte(refused))
	require.True(t, ok, out.String())
	require.Equal(t, "2", id)
	require.Contains(t, refused, "Nothing was run")
	require.Equal(t, int32(1), ran.Load(), "the refused call never ran")
	require.Equal(t, 3, g.begun, "notifications and the hello are not gated")
	require.Equal(t, 2, g.ends, "End only for an admitted request")
}

func TestRestartingReadsOnlyTheRestartingCode(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		line string
		id   string
		ok   bool
	}{
		{`{"jsonrpc":"2.0","id":7,"error":{"code":-32003,"message":"x"}}`, "7", true},
		{`{"jsonrpc":"2.0","id":"a","error":{"code":-32003,"message":"x"}}`, `"a"`, true},
		{`{"jsonrpc":"2.0","id":null,"error":{"code":-32003,"message":"x"}}`, "", false},
		{`{"jsonrpc":"2.0","id":7,"error":{"code":-32000,"message":"x"}}`, "", false},
		{`{"jsonrpc":"2.0","id":7,"result":{}}`, "", false},
		{`not json`, "", false},
	} {
		id, ok := mcpserver.Restarting([]byte(tc.line))
		require.Equal(t, tc.ok, ok, tc.line)
		require.Equal(t, tc.id, id, tc.line)
	}
}
