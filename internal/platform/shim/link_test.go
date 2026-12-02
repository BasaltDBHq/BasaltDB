//go:build linux || darwin

package shim_test

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"

	agentlinkv1 "github.com/basaltdbhq/basaltdb/api/agentlink/proto/basalt/agentlink/v1"
	"github.com/basaltdbhq/basaltdb/api/agentlink/proto/basalt/agentlink/v1/agentlinkv1connect"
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

// An engine of protocol 1 reads JSON-RPC lines and answers the shim's HTTP
// request with a JSON-RPC parse error: the shim says the engine is too old,
// and neither starts an engine nor waits for one.
func TestAnEngineThatSpeaksLinesIsTooOld(t *testing.T) {
	t.Parallel()
	socket := filepath.Join(socketDir(t), "bot.sock")
	serveRaw(t, socket, func(conn net.Conn) {
		in := bufio.NewReader(conn)
		for {
			if _, err := in.ReadString('\n'); err != nil {
				return
			}
			_, _ = conn.Write([]byte(`{"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"parse error"}}` + "\n"))
		}
	})
	var starts atomic.Int32
	c, _ := startShimWith(t, socket, shim.Options{ReconnectWait: time.Minute, Start: func(context.Context) error { starts.Add(1); return nil }})
	_, err := c.cs.CallTool(context.Background(), &mcp.CallToolParams{Name: "query", Arguments: map[string]any{}})
	var we *jsonrpc.Error
	require.ErrorAs(t, err, &we)
	require.Contains(t, we.Message, "restart the basalt engine")
	require.Zero(t, starts.Load())
}

// A peer that closes without answering is no engine: the fallback answers,
// not the engine-too-old message.
func TestAPeerThatClosesSilentlyIsUnreachable(t *testing.T) {
	t.Parallel()
	socket := filepath.Join(socketDir(t), "bot.sock")
	serveRaw(t, socket, func(net.Conn) {})
	c, _ := startShim(t, socket)
	body, isError := c.call(t, "query")
	require.True(t, isError)
	require.Equal(t, "UNAVAILABLE", body["code"])
	require.Equal(t, "ENGINE_UNREACHABLE", body["reason"])
}

// serveRaw runs answer on every connection to socket, then closes it.
func serveRaw(t *testing.T, socket string, answer func(net.Conn)) {
	t.Helper()
	ln, err := net.Listen("unix", socket)
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				answer(conn)
			}()
		}
	}()
}

// flakyListEngine fails its first tool list, then lists one tool.
type flakyListEngine struct {
	agentlinkv1connect.UnimplementedAgentLinkServiceHandler
	lists atomic.Int32
}

func (*flakyListEngine) Hello(context.Context, *connect.Request[agentlinkv1.HelloRequest]) (*connect.Response[agentlinkv1.HelloResponse], error) {
	return connect.NewResponse(&agentlinkv1.HelloResponse{Protocol: mcpserver.ShimProtocol, Build: "engine"}), nil
}

func (e *flakyListEngine) ListTools(context.Context, *connect.Request[agentlinkv1.ListToolsRequest]) (*connect.Response[agentlinkv1.ListToolsResponse], error) {
	if e.lists.Add(1) == 1 {
		return nil, connect.NewError(connect.CodeInternal, errors.New("no list yet"))
	}
	return connect.NewResponse(&agentlinkv1.ListToolsResponse{Tools: []*agentlinkv1.Tool{{Name: "extra", InputSchemaJson: []byte(`{"type":"object"}`)}}}), nil
}

func (*flakyListEngine) CallTool(context.Context, *connect.Request[agentlinkv1.CallToolRequest]) (*connect.Response[agentlinkv1.CallToolResponse], error) {
	return connect.NewResponse(&agentlinkv1.CallToolResponse{Text: `{"from":"engine"}`}), nil
}

// A tool list the shim could not read at start leaves the fallback's tools
// served, and the next call reads it again.
func TestAFailedToolListIsReadAgain(t *testing.T) {
	t.Parallel()
	socket := filepath.Join(socketDir(t), "bot.sock")
	ln, err := net.Listen("unix", socket)
	require.NoError(t, err)
	path, h := agentlinkv1connect.NewAgentLinkServiceHandler(&flakyListEngine{})
	mux := http.NewServeMux()
	mux.Handle(path, h)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: time.Second}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })

	c, _ := startShim(t, socket)
	body, isError := c.call(t, "query")
	require.False(t, isError)
	require.Equal(t, "engine", body["from"])
	tools, err := c.cs.ListTools(context.Background(), nil)
	require.NoError(t, err)
	require.Len(t, tools.Tools, 1)
	require.Equal(t, "extra", tools.Tools[0].Name)
}
