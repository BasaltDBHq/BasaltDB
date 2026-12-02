//go:build linux || darwin

package engine_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/engine"
	"github.com/basaltdbhq/basaltdb/internal/engine/out/engineos"
	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
	"github.com/basaltdbhq/basaltdb/internal/platform/shim"
)

// shortDir is a socket directory short enough for macOS's ~104-byte Unix
// socket path limit.
func shortDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "beng")
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func whoami(name string) mcpserver.Tool {
	return mcpserver.Tool{Name: "whoami", Call: func(context.Context, json.RawMessage) (any, error) {
		return map[string]string{"agent": name}, nil
	}}
}

func agent(name, dir string, uid uint32) engine.Agent {
	return engine.Agent{
		Name:       name,
		UID:        uid,
		SocketPath: filepath.Join(dir, name+".sock"),
		Server:     mcpServer{mcpserver.NewServer(mcpserver.Info{Version: "test"}, whoami(name))},
	}
}

// mcpServer is an agent's tool server as the engine serves it.
type mcpServer struct{ *mcpserver.Server }

func (s mcpServer) ServeSocket(ctx, draining context.Context, ln *net.UnixListener, peer func(*net.UnixConn) string, gate engine.Gate) error {
	return s.Server.ServeSocket(ctx, draining, ln, peer, gate)
}

func startEngine(t *testing.T, agents ...engine.Agent) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	e := engine.New(slog.New(slog.DiscardHandler), engineos.OS{}, agents)
	go func() { done <- e.Serve(ctx) }()
	t.Cleanup(func() {
		cancel()
		require.NoError(t, <-done)
		for _, a := range agents {
			_, err := os.Lstat(a.SocketPath)
			require.ErrorIs(t, err, os.ErrNotExist, "socket removed on shutdown")
		}
	})
	for _, a := range agents {
		waitListening(t, a.SocketPath)
	}
}

func waitListening(t *testing.T, path string) {
	t.Helper()
	require.Eventually(t, func() bool {
		c, err := net.Dial("unix", path)
		if err != nil {
			return false
		}
		c.Close()
		return true
	}, 5*time.Second, 10*time.Millisecond)
}

// fallback stands in for what basalt mcp answers while the engine is
// down; a call the engine took and dropped gets an error marked
// "abandoned".
var fallback = shim.Fallback{
	Tools: []mcpserver.Tool{{Name: "whoami", Call: func(context.Context, json.RawMessage) (any, error) {
		return map[string]string{"agent": "the shim"}, nil
	}}},
	Instructions: "test",
	Abandoned:    func(tool string) string { return `{"message": "abandoned ` + tool + `"}` },
}

func myUID() uint32 {
	return uint32(os.Getuid())
}

// client is an MCP client (the go-sdk's) on basalt mcp's stdio.
type client struct {
	cs      *mcp.ClientSession
	changed chan struct{}
}

// legacyVersion is the protocol version of the clients in use today: an
// initialize handshake, and list_changed on the session.
const legacyVersion = "2025-06-18"

// startClient runs basalt mcp for socket and connects an MCP client of the
// legacy protocol to it.
func startClient(t *testing.T, socket string, opts shim.Options) *client {
	t.Helper()
	return startClientAt(t, socket, opts, legacyVersion)
}

// startClientAt is startClient with the client's protocol version ("" for
// the SDK's latest).
func startClientAt(t *testing.T, socket string, opts shim.Options, version string) *client {
	t.Helper()
	clientIn, shimOut := io.Pipe()
	shimIn, clientOut := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = shim.ServeWith(ctx, socket, fallback, shimIn, shimOut, opts)
		_ = shimOut.Close()
	}()
	c := &client{changed: make(chan struct{}, 8)}
	mc := mcp.NewClient(&mcp.Implementation{Name: "test", Version: "1"}, &mcp.ClientOptions{
		ToolListChangedHandler: func(context.Context, *mcp.ToolListChangedRequest) { c.changed <- struct{}{} },
	})
	cs, err := mc.Connect(ctx, &mcp.IOTransport{Reader: clientIn, Writer: clientOut}, &mcp.ClientSessionOptions{ProtocolVersion: version})
	require.NoError(t, err)
	c.cs = cs
	t.Cleanup(func() { _ = cs.Close(); _ = clientOut.Close(); cancel(); <-done })
	return c
}

// call calls tool and returns its body, or the JSON-RPC error's message
// under "error".
func (c *client) call(ctx context.Context, tool string) map[string]any {
	res, err := c.cs.CallTool(ctx, &mcp.CallToolParams{Name: tool})
	if err != nil {
		return map[string]any{"error": err.Error()}
	}
	var body map[string]any
	if text, ok := res.Content[0].(*mcp.TextContent); ok {
		_ = json.Unmarshal([]byte(text.Text), &body)
	}
	if res.IsError {
		body["isError"] = true
	}
	return body
}

// callAsync calls tool and returns where its body arrives.
func (c *client) callAsync(ctx context.Context, tool string) <-chan map[string]any {
	ch := make(chan map[string]any, 1)
	go func() { ch <- c.call(ctx, tool) }()
	return ch
}

func answer(t *testing.T, ch <-chan map[string]any) map[string]any {
	t.Helper()
	select {
	case m := <-ch:
		return m
	case <-time.After(20 * time.Second):
		t.Fatal("no answer")
		return nil
	}
}

func TestShimCallsTheAgentsSocket(t *testing.T) {
	t.Parallel()
	dir := shortDir(t)
	bot, other := agent("bot", dir, myUID()), agent("other", dir, myUID())
	startEngine(t, bot, other)

	fi, err := os.Stat(bot.SocketPath)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o666), fi.Mode().Perm())

	ctx := context.Background()
	c := startClient(t, bot.SocketPath, shim.Options{})
	require.Equal(t, "bot", c.call(ctx, "whoami")["agent"])
	tools, err := c.cs.ListTools(ctx, nil)
	require.NoError(t, err)
	require.Len(t, tools.Tools, 1)
	require.Equal(t, "other", startClient(t, other.SocketPath, shim.Options{}).call(ctx, "whoami")["agent"])
}

func TestConnectionFromAnotherOSUserIsRefused(t *testing.T) {
	t.Parallel()
	dir := shortDir(t)
	bot := agent("bot", dir, myUID()+1)
	startEngine(t, bot)

	body := startClient(t, bot.SocketPath, shim.Options{}).call(context.Background(), "whoami")
	msg, _ := body["error"].(string)
	require.Contains(t, msg, `agent "bot"`)
	require.Contains(t, msg, "osUser", "it names who may use the socket")
	require.NotContains(t, msg, "abandoned")
}

func TestPeerCredentialFailureRefusesTheCall(t *testing.T) {
	t.Parallel()
	dir := shortDir(t)
	bot := agent("bot", dir, myUID())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	e := engine.New(slog.New(slog.DiscardHandler), engineos.OS{}, []engine.Agent{bot}).
		WithPeerUID(func(*net.UnixConn) (uint32, error) { return 0, io.ErrUnexpectedEOF })
	go func() { _ = e.Serve(ctx) }()
	waitListening(t, bot.SocketPath)

	body := startClient(t, bot.SocketPath, shim.Options{}).call(context.Background(), "whoami")
	require.Contains(t, body["error"], "refused this connection")
}

// A shim of protocol 1 writes JSON-RPC lines; the engine answers with the
// one refusal line it turns into the reconnect step for every request.
func TestAnOldShimGetsTheReconnectStep(t *testing.T) {
	t.Parallel()
	dir := shortDir(t)
	bot := agent("bot", dir, myUID())
	startEngine(t, bot)

	conn, err := net.Dial("unix", bot.SocketPath)
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write([]byte(`{"jsonrpc":"2.0","id":"basalt-hello","method":"basalt/hello","params":{"protocol":1,"build":"0.1.0-alpha"}}` + "\n"))
	require.NoError(t, err)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	line, err := bufio.NewReader(conn).ReadString('\n')
	require.NoError(t, err)
	var r struct {
		ID    any `json:"id"`
		Error struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	require.NoError(t, json.Unmarshal([]byte(line), &r), line)
	require.Nil(t, r.ID)
	require.Equal(t, -32001, r.Error.Code)
	require.Contains(t, r.Error.Message, "Reconnect the MCP server")
}

func TestStaleSocketIsReplacedButOtherFilesAreNot(t *testing.T) {
	t.Parallel()
	dir := shortDir(t)
	bot := agent("bot", dir, myUID())

	stale, err := net.ListenUnix("unix", &net.UnixAddr{Name: bot.SocketPath, Net: "unix"})
	require.NoError(t, err)
	stale.SetUnlinkOnClose(false)
	require.NoError(t, stale.Close())
	startEngine(t, bot)
	require.Equal(t, "bot", startClient(t, bot.SocketPath, shim.Options{}).call(context.Background(), "whoami")["agent"])

	other := agent("other", dir, myUID())
	require.NoError(t, os.WriteFile(other.SocketPath, []byte("keep me"), 0o600))
	err = engine.New(slog.New(slog.DiscardHandler), engineos.OS{}, []engine.Agent{other}).Serve(context.Background())
	require.ErrorContains(t, err, "not a socket")
	raw, err := os.ReadFile(other.SocketPath)
	require.NoError(t, err)
	require.Equal(t, "keep me", string(raw))
}

func TestShimAnswersItselfWithoutAnEngine(t *testing.T) {
	t.Parallel()
	c := startClient(t, filepath.Join(shortDir(t), "nobody.sock"), shim.Options{})
	require.Equal(t, "the shim", c.call(context.Background(), "whoami")["agent"])
	require.Equal(t, "test", c.cs.InitializeResult().Instructions)
}

// The engine comes up after the client started on the fallback: the next
// call reaches it with no new initialize, and the client is told the tool
// list changed.
func TestAnEngineThatStartsLaterTakesOverTheSession(t *testing.T) {
	t.Parallel()
	dir := shortDir(t)
	bot := agent("bot", dir, myUID())
	bot.Server = mcpServer{mcpserver.NewServer(mcpserver.Info{Version: "test"}, whoami("bot"), mcpserver.Tool{
		Name: "extra", Call: func(context.Context, json.RawMessage) (any, error) { return map[string]string{}, nil },
	})}
	c := startClient(t, bot.SocketPath, shim.Options{})
	ctx := context.Background()
	require.Equal(t, "the shim", c.call(ctx, "whoami")["agent"])

	startEngine(t, bot)
	require.Equal(t, "bot", c.call(ctx, "whoami")["agent"])
	select {
	case <-c.changed:
	case <-time.After(5 * time.Second):
		t.Fatal("no tools/list_changed")
	}
	tools, err := c.cs.ListTools(ctx, nil)
	require.NoError(t, err)
	names := make([]string, 0, len(tools.Tools))
	for _, tool := range tools.Tools {
		names = append(names, tool.Name)
	}
	require.ElementsMatch(t, []string{"whoami", "extra"}, names)
}

// A client's cancel ends the engine's call: the tool's context is done.
func TestACancelledCallCancelsTheEngineCall(t *testing.T) {
	t.Parallel()
	for _, version := range []string{legacyVersion, ""} {
		dir := shortDir(t)
		started, cancelled := make(chan struct{}), make(chan struct{})
		bot := agent("bot", dir, myUID())
		bot.Server = mcpServer{mcpserver.NewServer(mcpserver.Info{Version: "test"}, mcpserver.Tool{
			Name: "slow", Call: func(ctx context.Context, _ json.RawMessage) (any, error) {
				close(started)
				<-ctx.Done()
				close(cancelled)
				return nil, ctx.Err()
			},
		})}
		startEngine(t, bot)
		c := startClientAt(t, bot.SocketPath, shim.Options{}, version)
		ctx, cancel := context.WithCancel(context.Background())
		done := c.callAsync(ctx, "slow")
		<-started
		cancel()
		select {
		case <-cancelled:
		case <-time.After(5 * time.Second):
			t.Fatalf("version %q: the engine's call was not cancelled", version)
		}
		<-done
	}
}

func TestNewPanicsWithoutAgents(t *testing.T) {
	t.Parallel()
	require.Panics(t, func() { engine.New(slog.New(slog.DiscardHandler), engineos.OS{}, nil) })
	require.Panics(t, func() { engine.New(nil, engineos.OS{}, []engine.Agent{agent("a", "/tmp", 0)}) })
	require.Panics(t, func() {
		engine.New(slog.New(slog.DiscardHandler), engineos.OS{}, []engine.Agent{{Name: "a"}})
	})
}
