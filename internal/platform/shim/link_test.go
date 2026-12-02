//go:build linux || darwin

package shim_test

import (
	"context"
	"encoding/json"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
	"github.com/basaltdbhq/basaltdb/internal/platform/shim"
)

// refusingGate refuses the first n calls, as an engine that is restarting.
type refusingGate struct{ left atomic.Int32 }

func (g *refusingGate) Begin() bool { return g.left.Add(-1) < 0 }
func (g *refusingGate) End()        {}

// A call the engine answered as not run (restarting) is sent once more;
// a second refusal is passed on as -32003, and the tool never ran twice.
func TestACallNotRunIsSentOnceMore(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		refusals int32
		runs     int32
	}{{1, 1}, {2, 0}} {
		socket := filepath.Join(socketDir(t), "bot.sock")
		var runs atomic.Int32
		srv := mcpserver.NewServer(mcpserver.Info{Version: "engine"}, mcpserver.Tool{
			Name: "write", Call: func(context.Context, json.RawMessage) (any, error) {
				runs.Add(1)
				return map[string]string{"ok": "yes"}, nil
			},
		})
		gate := &refusingGate{}
		gate.left.Store(tc.refusals)
		serveEngineGated(t, socket, srv, gate)
		c, _ := startShimWith(t, socket, shim.Options{ReconnectWait: -1})
		_, err := c.cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "write", Arguments: map[string]any{}})
		require.Equal(t, tc.runs, runs.Load())
		if tc.runs == 1 {
			require.NoError(t, err)
			continue
		}
		var we *jsonrpc.Error
		require.ErrorAs(t, err, &we)
		require.EqualValues(t, -32003, we.Code)
		require.Contains(t, we.Message, "did not run this call")
	}
}

// A shim older than the engine serves gets the reconnect step and nothing
// runs.
func TestAShimTooOldForTheEngineIsRefused(t *testing.T) {
	t.Parallel()
	socket := filepath.Join(socketDir(t), "bot.sock")
	var runs atomic.Int32
	srv := mcpserver.NewServer(mcpserver.Info{Version: "engine"}, mcpserver.Tool{
		Name: "write", Call: func(context.Context, json.RawMessage) (any, error) { runs.Add(1); return map[string]string{}, nil },
	}).WithMinShimProtocol(mcpserver.ShimProtocol + 1)
	serveEngine(t, socket, srv)
	c, _ := startShimWith(t, socket, shim.Options{ReconnectWait: -1})
	_, err := c.cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "write", Arguments: map[string]any{}})
	var we *jsonrpc.Error
	require.ErrorAs(t, err, &we)
	require.EqualValues(t, -32002, we.Code)
	require.Contains(t, we.Message, "Reconnect the MCP server")
	require.Zero(t, runs.Load())
}
