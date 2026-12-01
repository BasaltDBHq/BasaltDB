package mcpserver

import (
	"testing"

	"github.com/stretchr/testify/require"
)

// Only a connection whose first MCP line opens a session of its own, an
// initialize or a 2026-07-28 request, starts without the pre-filled state.
// For a 2026-07-28 request the wire is the same either way (the SDK serves
// it by its _meta), so the decision is checked here.
func TestNeedsPreFillDecidesByTheFirstLine(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		line string
		want bool
	}{
		{`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}`, false},
		{`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"q","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}`, false},
		{`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"q"}}`, true},
		{`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"q","_meta":{"k":"v"}}}`, true},
		{`{"jsonrpc":"2.0","method":"notifications/initialized"}`, true},
		{`not json`, true},
	} {
		require.Equal(t, tc.want, needsPreFill([]byte(tc.line)), tc.line)
	}
}
