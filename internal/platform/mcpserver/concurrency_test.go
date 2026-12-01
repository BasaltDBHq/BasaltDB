package mcpserver_test

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
)

// wait is how long a test waits for something that must happen; it fails
// the test rather than hang it.
const wait = 10 * time.Second

// live is one connection served while the test writes its lines and reads
// its answers one by one.
type live struct {
	in      *io.PipeWriter
	answers chan mcpserver.Response
	done    chan error
}

// serveLive serves one connection opened with initialize through gate.
func serveLive(t *testing.T, s *mcpserver.Server, gate mcpserver.Gate) *live {
	t.Helper()
	inR, inW := io.Pipe()
	outR, outW := io.Pipe()
	l := &live{in: inW, answers: make(chan mcpserver.Response, 64), done: make(chan error, 1)}
	go func() {
		l.done <- s.ServeGated(context.Background(), inR, outW, gate)
		_ = outW.Close()
	}()
	go func() {
		defer close(l.answers)
		sc := bufio.NewScanner(outR)
		sc.Buffer(nil, mcpserver.MaxMessageBytes)
		for sc.Scan() {
			var r mcpserver.Response
			if json.Unmarshal(sc.Bytes(), &r) == nil {
				l.answers <- r
			}
		}
	}()
	t.Cleanup(func() { _ = inW.Close() })
	l.send(t, initialize, initialized)
	require.Equal(t, "init", l.next(t).ID)
	return l
}

// admitAll is a gate that admits every request.
type admitAll struct{}

func (admitAll) Begin() bool { return true }
func (admitAll) End()        {}

func (l *live) send(t *testing.T, lines ...string) {
	t.Helper()
	for _, line := range lines {
		_, err := l.in.Write([]byte(line + "\n"))
		require.NoError(t, err)
	}
}

func (l *live) next(t *testing.T) mcpserver.Response {
	t.Helper()
	select {
	case r, ok := <-l.answers:
		require.True(t, ok, "the connection ended")
		return r
	case <-time.After(wait):
		t.Fatal("no answer")
		return mcpserver.Response{}
	}
}

func callLine(id int, tool string) string {
	return fmt.Sprintf(`{"jsonrpc":"2.0","id":%d,"method":"tools/call","params":{"name":%q,"arguments":{}}}`, id, tool)
}

// blocking is a tool that signals started and then waits for release.
type blocking struct {
	started chan struct{}
	release chan struct{}
}

func newBlocking() blocking {
	return blocking{started: make(chan struct{}, 1), release: make(chan struct{})}
}

func (b blocking) tool(name string) mcpserver.Tool {
	return mcpserver.Tool{Name: name, Call: func(ctx context.Context, _ json.RawMessage) (any, error) {
		b.started <- struct{}{}
		select {
		case <-b.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		return map[string]string{"tool": name}, nil
	}}
}

func waitSignal(t *testing.T, c <-chan struct{}, what string) {
	t.Helper()
	select {
	case <-c:
	case <-time.After(wait):
		t.Fatal(what)
	}
}

// The client closes its input right after a call (the shim's finish, or an
// agent that exits): the call is still answered before the connection ends.
func TestACallInFlightWhenInputEndsIsAnswered(t *testing.T) {
	t.Parallel()
	b := newBlocking()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, b.tool("slow"))
	l := serveLive(t, s, admitAll{})
	l.send(t, callLine(2, "slow"))
	waitSignal(t, b.started, "the call never started")
	require.NoError(t, l.in.Close())

	select {
	case err := <-l.done:
		t.Fatalf("the connection ended with a call in flight: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(b.release)
	r := l.next(t)
	require.Equal(t, float64(2), r.ID)
	text, isError := toolText(t, resultMap(t, r))
	require.False(t, isError)
	require.JSONEq(t, `{"tool":"slow"}`, text)
	select {
	case err := <-l.done:
		require.NoError(t, err)
	case <-time.After(wait):
		t.Fatal("the connection did not end after its last answer")
	}
}

func TestConcurrentCallsAreAnsweredByID(t *testing.T) {
	t.Parallel()
	first, second := newBlocking(), newBlocking()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, first.tool("first"), second.tool("second"))
	l := serveLive(t, s, admitAll{})
	l.send(t, callLine(10, "first"), callLine(11, "second"))
	waitSignal(t, first.started, "the first call never started")
	waitSignal(t, second.started, "the second call never started while the first was in flight")

	close(second.release)
	r := l.next(t)
	require.Equal(t, float64(11), r.ID, "the call that ends first is answered first")
	text, _ := toolText(t, resultMap(t, r))
	require.JSONEq(t, `{"tool":"second"}`, text)

	close(first.release)
	r = l.next(t)
	require.Equal(t, float64(10), r.ID)
	text, _ = toolText(t, resultMap(t, r))
	require.JSONEq(t, `{"tool":"first"}`, text)
}

func TestTheNoticeIsAddedOnceUnderConcurrentCalls(t *testing.T) {
	t.Parallel()
	const calls = 10
	var arrived sync.WaitGroup
	arrived.Add(calls)
	all := make(chan struct{})
	go func() { arrived.Wait(); close(all) }()
	notice := "WARNING: a newer release"
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt", Notice: func() string { return notice }},
		mcpserver.Tool{Name: "q", Call: func(ctx context.Context, _ json.RawMessage) (any, error) {
			arrived.Done()
			select { // every call is in flight before any ends
			case <-all:
			case <-ctx.Done():
				return nil, ctx.Err()
			}
			return map[string]string{}, nil
		}})
	l := serveLive(t, s, admitAll{})
	for id := range calls {
		l.send(t, callLine(100+id, "q"))
	}
	noticed := 0
	seen := map[float64]bool{}
	for range calls {
		r := l.next(t)
		id, ok := r.ID.(float64)
		require.True(t, ok, "%v", r.ID)
		seen[id] = true
		content, ok := resultMap(t, r)["content"].([]any)
		require.True(t, ok)
		if len(content) == 2 {
			require.Contains(t, fmt.Sprint(content[1]), notice)
			noticed++
		} else {
			require.Len(t, content, 1)
		}
	}
	require.Len(t, seen, calls, "every call answered once")
	require.Equal(t, 1, noticed, "exactly one result carries the notice")
}

// inFlightGate admits every request and records the most requests it held
// at once.
type inFlightGate struct {
	mu                  sync.Mutex
	begun, ended, inUse int
	most                int
}

func (g *inFlightGate) Begin() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.begun++
	g.inUse++
	g.most = max(g.most, g.inUse)
	return true
}

func (g *inFlightGate) End() {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.ended++
	g.inUse--
}

func (g *inFlightGate) held() int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.inUse
}

func (g *inFlightGate) counts() (begun, ended, inUse, most int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.begun, g.ended, g.inUse, g.most
}

// The engine's restart waits for the gate to empty: every call in flight
// holds it, and each is let go once.
func TestTheGateCountsEveryCallInFlight(t *testing.T) {
	t.Parallel()
	first, second := newBlocking(), newBlocking()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, first.tool("first"), second.tool("second"))
	g := &inFlightGate{}
	l := serveLive(t, s, g)
	l.send(t, callLine(2, "first"), callLine(3, "second"))
	waitSignal(t, first.started, "the first call never started")
	waitSignal(t, second.started, "the second call never started")
	require.Equal(t, 2, g.held(), "both calls hold the gate")

	close(first.release)
	close(second.release)
	l.next(t)
	l.next(t)
	require.NoError(t, l.in.Close())
	select {
	case err := <-l.done:
		require.NoError(t, err)
	case <-time.After(wait):
		t.Fatal("the connection did not end")
	}
	begun, ended, inUse, most := g.counts()
	require.Equal(t, 3, begun, "initialize and the two calls; the notification is not gated")
	require.Equal(t, begun, ended, "every Begin has its End")
	require.Zero(t, inUse)
	require.Equal(t, 2, most)
}

// A client cancels a call that waits (a held write waiting for a
// passkey): the tool's context ends, and the connection goes on serving.
func TestACancelledCallCancelsTheToolContext(t *testing.T) {
	t.Parallel()
	started := make(chan struct{})
	var cancelled, wroteAfter atomic.Bool
	ended := make(chan struct{})
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, mcpserver.Tool{Name: "held", Call: func(ctx context.Context, _ json.RawMessage) (any, error) {
		defer close(ended)
		close(started)
		select {
		case <-ctx.Done():
			cancelled.Store(true)
			return nil, ctx.Err()
		case <-time.After(wait):
			wroteAfter.Store(true) // the write would go ahead here
			return map[string]string{"applied": "yes"}, nil
		}
	}}, mcpserver.Tool{Name: "quick", Call: func(context.Context, json.RawMessage) (any, error) {
		return map[string]string{"quick": "yes"}, nil
	}})
	l := serveLive(t, s, admitAll{})
	l.send(t, callLine(7, "held"))
	waitSignal(t, started, "the call never started")
	l.send(t, `{"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":7,"reason":"the person gave up"}}`)
	waitSignal(t, ended, "the tool's context was not cancelled")
	require.True(t, cancelled.Load())
	require.False(t, wroteAfter.Load(), "nothing is written after the cancel")

	// The ping is the plan's check; the call after it shows the SDK
	// session itself goes on, whoever answers the ping.
	l.send(t, `{"jsonrpc":"2.0","id":8,"method":"ping"}`, callLine(9, "quick"))
	got := map[float64]bool{}
	for !got[8] || !got[9] {
		r := l.next(t)
		id, ok := r.ID.(float64)
		require.True(t, ok, "%v", r.ID)
		if id == 7 {
			// The SDK may still answer a cancelled call; it must not be a
			// success.
			if r.Error == nil {
				text, isError := toolText(t, resultMap(t, r))
				require.True(t, isError, text)
				require.False(t, strings.Contains(text, "applied"), text)
			}
			continue
		}
		require.Nil(t, r.Error, "the connection still serves: %v", r.Error)
		if id == 9 {
			text, isError := toolText(t, resultMap(t, r))
			require.False(t, isError)
			require.JSONEq(t, `{"quick":"yes"}`, text)
		}
		got[id] = true
	}
}
