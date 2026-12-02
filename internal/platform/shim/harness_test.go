//go:build linux || darwin

package shim_test

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"os"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"

	mcpcontract "github.com/basaltdbhq/basaltdb/api/mcp"
	"github.com/basaltdbhq/basaltdb/internal/app"
	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
	"github.com/basaltdbhq/basaltdb/internal/platform/shim"
	"github.com/basaltdbhq/basaltdb/internal/status"
	"github.com/basaltdbhq/basaltdb/internal/status/in/statusmcp"
)

// client is an MCP client (the go-sdk's) on the shim's stdio.
type client struct {
	in *io.PipeWriter
	cs *mcp.ClientSession
}

// request calls tools/call with params and returns the result as JSON
// decodes it.
func (c *client) request(t *testing.T, _ string, params map[string]any) map[string]any {
	t.Helper()
	p := &mcp.CallToolParams{Name: params["name"].(string), Arguments: params["arguments"]}
	if m, ok := params["_meta"].(map[string]any); ok {
		p.Meta = m
	}
	res, err := c.cs.CallTool(context.Background(), p)
	require.NoError(t, err)
	raw, err := json.Marshal(res)
	require.NoError(t, err)
	var out map[string]any
	require.NoError(t, json.Unmarshal(raw, &out))
	return out
}

// call runs tools/call and returns the decoded body and isError.
func (c *client) call(t *testing.T, tool string) (map[string]any, bool) {
	t.Helper()
	res, err := c.cs.CallTool(context.Background(), &mcp.CallToolParams{Name: tool, Arguments: map[string]any{}})
	require.NoError(t, err)
	text := res.Content[0].(*mcp.TextContent).Text
	var body map[string]any
	require.NoError(t, json.Unmarshal([]byte(text), &body), text)
	return body, res.IsError
}

func socketDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "bshim") // short: Unix socket paths
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

// startShim runs basalt mcp for socket with the engine-down fallback, as
// the agent's MCP client would start it.
func startShim(t *testing.T, socket string) (*client, <-chan error) {
	t.Helper()
	return startShimWith(t, socket, shim.Options{ReconnectWait: -1})
}

// startShimWith is startShim with the relay's options.
func startShimWith(t *testing.T, socket string, opts shim.Options) (*client, <-chan error) {
	t.Helper()
	cmds := guidance.NewCommands("bot", "", config.DefaultPath("linux"), "linux", testServiceManager())
	down := statusmcp.EngineDown{Host: testEngineHost(), Name: "bot", Commands: cmds, Log: slog.New(slog.DiscardHandler), Now: time.Now}
	fallback := shim.Fallback{Tools: downTools(down), Instructions: app.Instructions, Abandoned: down.AbandonedText}
	clientIn, shimOut := io.Pipe()
	shimIn, clientOut := io.Pipe()
	done := make(chan error, 1)
	go func() {
		err := shim.ServeWith(context.Background(), socket, fallback, shimIn, shimOut, opts)
		_ = shimOut.Close()
		done <- err
	}()
	cs, err := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, nil).
		Connect(context.Background(), &mcp.IOTransport{Reader: clientIn, Writer: clientOut}, nil)
	require.NoError(t, err)
	t.Cleanup(func() { _ = clientOut.Close() })
	return &client{in: clientOut, cs: cs}, done
}

// serveEngine serves srv on socket, as the engine serves an agent's socket,
// until the test ends.
func serveEngine(t *testing.T, socket string, srv *mcpserver.Server) {
	t.Helper()
	serveEngineGated(t, socket, srv, openGate{})
}

// serveEngineGated is serveEngine with every call admitted by gate.
func serveEngineGated(t *testing.T, socket string, srv *mcpserver.Server, gate mcpserver.Gate) {
	t.Helper()
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = srv.ServeSocket(ctx, ctx, ln, func(*net.UnixConn) string { return "" }, gate) }()
}

type openGate struct{}

func (openGate) Begin() bool { return true }
func (openGate) End()        {}

// fakeEngine serves a query tool on socket until the test ends.
func fakeEngine(t *testing.T, socket string) {
	t.Helper()
	serveEngine(t, socket, mcpserver.NewServer(mcpserver.Info{Version: "engine"}, mcpserver.Tool{
		Name: "query",
		Call: func(context.Context, json.RawMessage) (any, error) { return map[string]string{"from": "engine"}, nil },
	}))
}

// testServiceManager is a service manager with fixed commands: no shim test
// reads them.
func testServiceManager() guidance.ServiceManager {
	return guidance.ServiceManager{
		StartCommand: func(string) string { return "start-the-engine" },
		RestartArgs:  func(string) []string { return []string{"restart-the-engine"} },
	}
}

// testEngineHost is what the engine-down status reads from the host, fixed.
func testEngineHost() status.EngineHost {
	return status.EngineHost{
		LatestGuardVersion: func() int { return 1 },
		StartHoldOffUntil:  func(guidance.LastStop, string, time.Time) (time.Time, bool) { return time.Time{}, false },
	}
}

// downTools are down's tools as the engine serves them while it is down:
// every IMPLEMENTED contract, and status, each answering down.Call.
func downTools(down statusmcp.EngineDown) []mcpserver.Tool {
	var out []mcpserver.Tool
	for _, c := range mcpcontract.MustLoad() {
		if c.Status == mcpcontract.StatusImplemented || c.Name == guidance.ToolStatus {
			out = append(out, mcpserver.Tool{Name: c.Name, Description: c.Description, InputSchema: c.InputSchema, Call: down.Call(c.Name)})
		}
	}
	return out
}
