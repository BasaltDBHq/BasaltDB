package mcpserver_test

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
)

// waitFor bounds a test step that hangs without the fix it covers.
const waitFor = 5 * time.Second

// liveConn is one connection served over pipes, read and written a line at
// a time.
type liveConn struct {
	t     *testing.T
	in    *io.PipeWriter
	lines chan string
	done  chan error
}

func startConn(t *testing.T, s *mcpserver.Server, gate mcpserver.Gate) *liveConn {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	c := &liveConn{t: t, in: inW, lines: make(chan string, 64), done: make(chan error, 1)}
	if gate == nil {
		gate = &countingGate{open: 1 << 30}
	}
	go func() {
		err := s.ServeGated(context.Background(), inR, outW, gate)
		_ = outW.Close()
		c.done <- err
	}()
	go func() {
		sc := bufio.NewScanner(outR)
		sc.Buffer(make([]byte, 64<<10), 1<<20)
		for sc.Scan() {
			c.lines <- sc.Text()
		}
		close(c.lines)
	}()
	t.Cleanup(func() { _ = inW.Close() })
	return c
}

func (c *liveConn) send(lines ...string) {
	c.t.Helper()
	for _, l := range lines {
		_, err := io.WriteString(c.in, l+"\n")
		require.NoError(c.t, err)
	}
}

func (c *liveConn) recv() string {
	c.t.Helper()
	select {
	case l, ok := <-c.lines:
		require.True(c.t, ok, "the connection ended")
		return l
	case <-time.After(waitFor):
		c.t.Fatal("no answer")
		return ""
	}
}

func (c *liveConn) recvResponse() mcpserver.Response {
	c.t.Helper()
	var r mcpserver.Response
	require.NoError(c.t, json.Unmarshal([]byte(c.recv()), &r))
	return r
}

// end closes the input and waits for Serve to return.
func (c *liveConn) end() error {
	c.t.Helper()
	require.NoError(c.t, c.in.Close())
	select {
	case err := <-c.done:
		return err
	case <-time.After(waitFor):
		c.t.Fatal("the connection did not end after its input did")
		return nil
	}
}

// blocker is a tool that runs until released or cancelled.
type blocker struct {
	started chan struct{}
	release chan struct{}
}

func newBlocker() *blocker {
	return &blocker{started: make(chan struct{}, 8), release: make(chan struct{})}
}

func (b *blocker) tool() mcpserver.Tool {
	return mcpserver.Tool{Name: "block", Call: func(ctx context.Context, _ json.RawMessage) (any, error) {
		b.started <- struct{}{}
		select {
		case <-b.release:
		case <-ctx.Done():
		}
		return map[string]string{"done": "yes"}, nil
	}}
}

func (b *blocker) waitStarted(t *testing.T) {
	t.Helper()
	select {
	case <-b.started:
	case <-time.After(waitFor):
		t.Fatal("the call did not start")
	}
}

func serveWithin(t *testing.T, s *mcpserver.Server, lines ...string) []mcpserver.Response {
	t.Helper()
	got := make(chan []mcpserver.Response, 1)
	go func() { got <- serve(t, s, lines...) }()
	select {
	case r := <-got:
		return r
	case <-time.After(waitFor):
		t.Fatal("the connection did not end after its input did")
		return nil
	}
}

func TestAnIDAbove2To53IsAnsweredAndTheConnectionEnds(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, mcpserver.Tool{Name: "q", Call: noop})
	c := startConn(t, s, nil)
	c.send(initialize, initialized)
	require.Equal(t, "init", c.recvResponse().ID)
	c.send(`{"jsonrpc":"2.0","id":9007199254740993,"method":"tools/call","params":{"name":"q"}}`)
	require.Contains(t, c.recv(), `"id":9007199254740993,`, "the id is answered exactly")
	require.NoError(t, c.end())
}

func TestACancelledCallWithANegativeZeroIDLetsTheConnectionEnd(t *testing.T) {
	t.Parallel()
	b := newBlocker()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, b.tool())
	c := startConn(t, s, nil)
	meta := `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
	c.send(`{"jsonrpc":"2.0","id":0,"method":"tools/call","params":{"name":"block",` + meta + `}}`)
	b.waitStarted(t)
	c.send(`{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":-0}}`)
	require.NoError(t, c.end())
}

func TestAReusedInFlightIDIsRefused(t *testing.T) {
	t.Parallel()
	b := newBlocker()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, b.tool())
	c := startConn(t, s, nil)
	c.send(initialize, initialized)
	require.Equal(t, "init", c.recvResponse().ID)
	call := `{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"block"}}`
	c.send(call)
	b.waitStarted(t)
	c.send(call)
	refused := c.recvResponse()
	require.InDelta(t, 5, refused.ID, 0)
	require.NotNil(t, refused.Error)
	require.Equal(t, -32600, refused.Error.Code)
	close(b.release)
	answered := c.recvResponse()
	require.InDelta(t, 5, answered.ID, 0)
	require.Nil(t, answered.Error)
	require.NoError(t, c.end())
}

func TestAMalformedBatchIsRefusedAndTheSessionGoesOn(t *testing.T) {
	t.Parallel()
	v2026 := `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
	call := func(id int, meta string) string {
		params := `{"name":"q"`
		if meta != "" {
			params += "," + meta
		}
		return `{"jsonrpc":"2.0","id":` + strconv.Itoa(id) + `,"method":"tools/call","params":` + params + `}}`
	}
	for name, tc := range map[string]struct {
		before []string // answered, before the batch
		batch  string
		meta   string // of the call after it
	}{
		"on a 2026-07-28 session": {
			before: []string{call(1, v2026)},
			batch:  `[` + call(2, v2026) + `]`,
			meta:   v2026,
		},
		"after an initialize sent in a batch": {
			batch: `[` + initializeAt("2025-03-26") + `]`,
		},
		"with a duplicate id": {
			before: []string{initializeAt("2025-03-26")},
			batch:  `[{"jsonrpc":"2.0","id":2,"method":"ping"},{"jsonrpc":"2.0","id":2,"method":"ping"}]`,
		},
		"on a session that has not initialized": {
			batch: `[{"jsonrpc":"2.0","id":2,"method":"ping"}]`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, mcpserver.Tool{Name: "q", Call: noop})
			c := startConn(t, s, nil)
			for _, l := range tc.before {
				c.send(l)
				require.Nil(t, c.recvResponse().Error, l)
			}
			c.send(tc.batch)
			refused := c.recvResponse()
			require.Nil(t, refused.ID)
			require.NotNil(t, refused.Error)
			require.Equal(t, -32600, refused.Error.Code)
			c.send(call(3, tc.meta))
			after := c.recvResponse()
			require.Nil(t, after.Error, "the session goes on")
			require.NoError(t, c.end())
		})
	}
}

func TestABatchReusingAnUnansweredIDIsRefused(t *testing.T) {
	t.Parallel()
	b := newBlocker()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, b.tool())
	c := startConn(t, s, nil)
	c.send(initializeAt("2025-03-26"))
	require.Nil(t, c.recvResponse().Error)
	c.send(`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"block"}}`)
	b.waitStarted(t)
	c.send(`[{"jsonrpc":"2.0","id":5,"method":"ping"}]`)
	refused := c.recvResponse()
	require.Nil(t, refused.ID)
	require.Equal(t, -32600, refused.Error.Code)
	close(b.release)
	require.Nil(t, c.recvResponse().Error)
	c.send(`[{"jsonrpc":"2.0","id":6,"method":"ping"},{"jsonrpc":"2.0","id":7,"method":"ping"}]`)
	var batch []mcpserver.Response
	require.NoError(t, json.Unmarshal([]byte(c.recv()), &batch), "a batch on 2025-03-26 is served")
	require.Len(t, batch, 2)
	require.NoError(t, c.end())
}

func TestABatchOnAnInitializedOldSessionIsServed(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"})
	// The lines arrive at once: the batch is read once the initialize is
	// answered.
	var out strings.Builder
	in := initializeAt("2024-11-05") + "\n" + `[{"jsonrpc":"2.0","id":2,"method":"ping"}]` + "\n"
	require.NoError(t, s.Serve(context.Background(), strings.NewReader(in), &out))
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	require.Len(t, lines, 2, out.String())
	require.JSONEq(t, `[{"jsonrpc":"2.0","id":2,"result":{}}]`, lines[1])
}

// refuseFirst refuses the first request and admits the rest.
type refuseFirst struct {
	mu   sync.Mutex
	seen int
}

func (g *refuseFirst) Begin() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.seen++
	return g.seen > 1
}

func (*refuseFirst) End() {}

func TestARefusedInitializeSetsNoVersion(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, mcpserver.Tool{Name: "q", Call: noop})
	c := startConn(t, s, &refuseFirst{})
	c.send(initializeAt("2025-03-26"))
	require.Equal(t, mcpserver.ErrCodeRestarting, c.recvResponse().Error.Code)
	c.send(initializeAt("2025-06-18"))
	require.Nil(t, c.recvResponse().Error)
	c.send(`[{"jsonrpc":"2.0","id":2,"method":"ping"}]`)
	require.Equal(t, -32600, c.recvResponse().Error.Code, "no batch on 2025-06-18")
	c.send(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"q"}}`)
	require.Nil(t, c.recvResponse().Error, "the session goes on")
	require.NoError(t, c.end())
}

func TestAPingFirstConnectionStillInitializes(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, mcpserver.Tool{Name: "q", Call: noop})
	resps := serveWithin(t, s, `{"jsonrpc":"2.0","id":1,"method":"ping"}`, initialize, initialized,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"q"}}`)
	require.Len(t, resps, 3)
	require.Equal(t, map[string]any{}, resultMap(t, resps[0]))
	require.Equal(t, "2025-06-18", resultMap(t, resps[1])["protocolVersion"])
	require.Nil(t, resps[2].Error)
}

func TestANotificationFirstConnectionStillInitializes(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, mcpserver.Tool{Name: "q", Call: noop})
	resps := serveWithin(t, s, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":9}}`, initialize, initialized,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"q"}}`)
	require.Len(t, resps, 2)
	require.Equal(t, "2025-06-18", resultMap(t, resps[0])["protocolVersion"])
	require.Nil(t, resps[1].Error)
}

func TestAnInitializedFirstConnectionStillInitializes(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, mcpserver.Tool{Name: "q", Call: noop})
	resps := serveWithin(t, s, initialized, initialize, initialized,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"q"}}`)
	require.Len(t, resps, 2)
	require.Equal(t, "2025-06-18", resultMap(t, resps[0])["protocolVersion"])
	require.Nil(t, resps[1].Error)
}

func TestAPingFirstConnectionServesACallWithoutInitialize(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, mcpserver.Tool{Name: "q", Call: func(context.Context, json.RawMessage) (any, error) {
		return map[string]string{"a": "b"}, nil
	}})
	resps := serveWithin(t, s, `{"jsonrpc":"2.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"q"}}`)
	require.Len(t, resps, 2)
	require.Equal(t, map[string]any{}, resultMap(t, resps[0]))
	text, isError := toolText(t, resultMap(t, resps[1]))
	require.False(t, isError)
	require.JSONEq(t, `{"a":"b"}`, text)
}

func TestAPingBeforeTheSessionIsGated(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"})
	g := &countingGate{}
	var out strings.Builder
	require.NoError(t, s.ServeGated(context.Background(), strings.NewReader(`{"jsonrpc":"2.0","id":1,"method":"ping"}`), &out, g))
	id, ok := mcpserver.Restarting([]byte(out.String()))
	require.True(t, ok, out.String())
	require.Equal(t, "1", id)
}

// drainGate stands for the engine's gate during a restart drain: once
// closed, it admits nothing, and the connection is read for grace after
// the drain starts and after each answer.
type drainGate struct {
	mu     sync.Mutex
	closed bool
	conn   net.Conn
	grace  time.Duration
}

func (g *drainGate) Begin() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return !g.closed
}

func (g *drainGate) End() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.closed {
		_ = g.conn.SetReadDeadline(time.Now().Add(g.grace))
	}
}

func (g *drainGate) close() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.closed = true
	_ = g.conn.SetReadDeadline(time.Now().Add(g.grace))
}

func TestARequestReadAfterTheDrainDeadlineIsRefusedAsRestarting(t *testing.T) {
	t.Parallel()
	b := newBlocker()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, b.tool())
	srv, cli := net.Pipe()
	t.Cleanup(func() { _ = cli.Close(); _ = srv.Close() })
	gate := &drainGate{conn: srv, grace: 200 * time.Millisecond}
	done := make(chan error, 1)
	go func() { done <- s.ServeGated(context.Background(), srv, srv, gate) }()
	lines := make(chan string, 16)
	go func() {
		sc := bufio.NewScanner(cli)
		for sc.Scan() {
			lines <- sc.Text()
		}
		close(lines)
	}()
	recv := func() string {
		t.Helper()
		select {
		case l := <-lines:
			return l
		case <-time.After(waitFor):
			t.Fatal("no answer")
			return ""
		}
	}
	send := func(l string) {
		t.Helper()
		require.NoError(t, cli.SetWriteDeadline(time.Now().Add(2*time.Second)))
		_, err := io.WriteString(cli, l+"\n")
		require.NoError(t, err, "the connection is still read")
	}
	send(initialize)
	send(initialized)
	require.Contains(t, recv(), `"id":"init"`)
	send(`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"block"}}`)
	b.waitStarted(t)

	gate.close()
	time.Sleep(3 * gate.grace) // the read deadline passes while the call runs
	// The late request waits unread, as in a socket's buffer, until the
	// connection is read again.
	late := make(chan error, 1)
	go func() {
		_ = cli.SetWriteDeadline(time.Now().Add(waitFor))
		_, err := io.WriteString(cli, `{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"block"}}`+"\n")
		late <- err
	}()
	close(b.release)
	require.Contains(t, recv(), `"id":2,"result"`)
	require.NoError(t, <-late, "the connection is read again after the answer")
	id, ok := mcpserver.Restarting([]byte(recv()))
	require.True(t, ok, "a late request is refused as not run")
	require.Equal(t, "3", id)
	select {
	case <-done:
	case <-time.After(waitFor):
		t.Fatal("the connection was not closed after the grace")
	}
}

func TestABatchFromAnOldShimIsRefused(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt", Version: "engine"}).WithMinShimProtocol(mcpserver.ShimProtocol + 1)
	var out strings.Builder
	in := string(mcpserver.HelloLine("old")) +
		`[{"jsonrpc":"2.0","id":2,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"}]` + "\n"
	require.NoError(t, s.Serve(context.Background(), strings.NewReader(in), &out))
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	require.Len(t, lines, 2, out.String())
	var batch []mcpserver.Response
	require.NoError(t, json.Unmarshal([]byte(lines[1]), &batch))
	require.Len(t, batch, 1, "the notification gets no answer")
	require.InDelta(t, 2, batch[0].ID, 0)
	require.Equal(t, mcpserver.ErrCodeVersionMismatch, batch[0].Error.Code)
}

func TestAMethodBesideMCPCannotShadowTheSDKs(t *testing.T) {
	t.Parallel()
	for _, name := range []string{"ping", "tools/call", "logging/setLevel", "server/discover", "subscriptions/listen", mcpserver.HelloMethod} {
		require.Panics(t, func() {
			mcpserver.NewServer(mcpserver.Info{Name: "basalt"}).WithMethods(map[string]mcpserver.MethodFunc{name: noop})
		}, name)
	}
}

func TestAListenForToolListChangesIsAnsweredAtOnce(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, mcpserver.Tool{Name: "q", Call: noop})
	c := startConn(t, s, nil)
	meta := `"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}`
	c.send(`{"jsonrpc":"2.0","id":7,"method":"subscriptions/listen","params":{"notifications":{"toolsListChanged":true},` + meta + `}}`)
	var ack struct {
		Method string `json:"method"`
		Params struct {
			Notifications map[string]any `json:"notifications"`
		} `json:"params"`
	}
	require.NoError(t, json.Unmarshal([]byte(c.recv()), &ack))
	require.Equal(t, "notifications/subscriptions/acknowledged", ack.Method)
	require.Empty(t, ack.Params.Notifications, "the tools never change, so nothing is agreed")
	r := c.recvResponse()
	require.InDelta(t, 7, r.ID, 0)
	require.Nil(t, r.Error)
	require.NoError(t, c.end(), "close does not wait for the listen")
}

func TestInitializeAdvertisesOnlyTools(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, mcpserver.Tool{Name: "q", Call: noop})
	resps := serve(t, s, initializeAt("2025-11-25"))
	require.Len(t, resps, 1)
	require.JSONEq(t, `{"tools":{}}`, mustJSON(t, resultMap(t, resps[0])["capabilities"]))
}

func TestAResponseBeforeTheSessionIsDropped(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, mcpserver.Tool{Name: "q", Call: noop})
	resps := serveWithin(t, s, `{"jsonrpc":"2.0","id":9,"result":{}}`, initialize, initialized,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"q"}}`)
	require.Len(t, resps, 2)
	require.Equal(t, "2025-06-18", resultMap(t, resps[0])["protocolVersion"])
	require.Nil(t, resps[1].Error)
}
