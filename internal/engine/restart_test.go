//go:build linux || darwin

package engine_test

import (
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/engine"
	"github.com/basaltdbhq/basaltdb/internal/engine/out/engineos"
	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
	"github.com/basaltdbhq/basaltdb/internal/platform/shim"
)

// restartTools are an engine build's tools: write counts its runs, slow
// runs until release is closed or its call is cancelled.
type restartTools struct {
	build   string
	writes  atomic.Int32
	started chan struct{}
	release chan struct{}
	// cancelled is set when slow ended by cancellation.
	cancelled atomic.Bool
}

func newRestartTools(build string) *restartTools {
	return &restartTools{build: build, started: make(chan struct{}, 1), release: make(chan struct{})}
}

func (r *restartTools) server() *mcpserver.Server {
	return mcpserver.NewServer(mcpserver.Info{Version: r.build},
		mcpserver.Tool{Name: "write", Call: func(context.Context, json.RawMessage) (any, error) {
			r.writes.Add(1)
			return map[string]string{"build": r.build}, nil
		}},
		mcpserver.Tool{Name: "slow", Call: func(ctx context.Context, _ json.RawMessage) (any, error) {
			r.started <- struct{}{}
			select {
			case <-r.release:
				return map[string]string{"build": r.build}, nil
			case <-ctx.Done():
				r.cancelled.Store(true)
				return nil, ctx.Err()
			}
		}},
	)
}

// restartingEngine serves tools on socket and stops for a restart when
// upgrade is closed.
type restartingEngine struct {
	done   chan error
	cancel context.CancelFunc
}

func startRestarting(t *testing.T, socket string, tools *restartTools, upgrade <-chan struct{}, idle, drain time.Duration) *restartingEngine {
	t.Helper()
	a := engine.Agent{Name: "bot", UID: myUID(), SocketPath: socket, Server: mcpServer{tools.server()}}
	e := engine.New(slog.New(slog.DiscardHandler), engineos.OS{}, []engine.Agent{a}).WithRestart(engine.Restart{
		Upgrade: func(ctx context.Context) error {
			select {
			case <-upgrade:
				return nil
			case <-ctx.Done():
				return ctx.Err()
			}
		},
		IdleWait: idle, DrainWait: drain,
	})
	ctx, cancel := context.WithCancel(context.Background())
	r := &restartingEngine{done: make(chan error, 1), cancel: cancel}
	go func() { r.done <- e.Serve(ctx) }()
	t.Cleanup(cancel)
	waitListening(t, socket)
	return r
}

func (r *restartingEngine) stopped(t *testing.T) error {
	t.Helper()
	select {
	case err := <-r.done:
		return err
	case <-time.After(10 * time.Second):
		t.Fatal("the engine did not stop")
		return nil
	}
}

func TestAnIdleEngineRestartsAndTheNextCallReachesTheNewOne(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	socket := shortDir(t) + "/bot.sock"
	oldTools, newTools := newRestartTools("old"), newRestartTools("new")
	upgrade := make(chan struct{})
	old := startRestarting(t, socket, oldTools, upgrade, time.Minute, time.Minute)
	c := startClient(t, socket, shim.Options{ReconnectWait: 10 * time.Second})
	require.Equal(t, "old", answer(t, c.callAsync(ctx, "write"))["build"])

	close(upgrade)
	require.ErrorIs(t, old.stopped(t), engine.ErrRestart)
	_, err := os.Lstat(socket)
	require.ErrorIs(t, err, os.ErrNotExist, "the socket is gone, so a shim waits for the new engine")

	// The new binary starts, as exec does, while the next call waits.
	next := c.callAsync(ctx, "write")
	time.Sleep(200 * time.Millisecond)
	startRestarting(t, socket, newTools, make(chan struct{}), time.Minute, time.Minute)
	body := answer(t, next)
	require.Equal(t, "new", body["build"], "%v", body)
	require.EqualValues(t, 1, oldTools.writes.Load())
	require.EqualValues(t, 1, newTools.writes.Load())
}

func TestARestartLetsTheRunningCallFinishAndSendsTheQueuedOneToTheNewEngine(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	socket := shortDir(t) + "/bot.sock"
	oldTools, newTools := newRestartTools("old"), newRestartTools("new")
	upgrade := make(chan struct{})
	// No idle moment within 10 ms: the gate closes while slow runs.
	old := startRestarting(t, socket, oldTools, upgrade, 10*time.Millisecond, time.Minute)
	c := startClient(t, socket, shim.Options{ReconnectWait: 10 * time.Second})

	slow := c.callAsync(ctx, "slow")
	<-oldTools.started
	close(upgrade)
	time.Sleep(100 * time.Millisecond)
	// A write the client sends now waits behind slow on its connection.
	write := c.callAsync(ctx, "write")
	time.Sleep(100 * time.Millisecond)
	close(oldTools.release)

	require.Equal(t, "old", answer(t, slow)["build"], "the running call finished on the old engine")
	require.ErrorIs(t, old.stopped(t), engine.ErrRestart)
	startRestarting(t, socket, newTools, make(chan struct{}), time.Minute, time.Minute)

	require.Equal(t, "new", answer(t, write)["build"], "the old engine did not run it, so the shim sent it to the new one")
	require.Zero(t, oldTools.writes.Load())
	require.EqualValues(t, 1, newTools.writes.Load(), "run exactly once")
	require.False(t, oldTools.cancelled.Load())
}

func TestARestartWaitsForAMomentWithNoCallRunning(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	socket := shortDir(t) + "/bot.sock"
	tools := newRestartTools("old")
	upgrade := make(chan struct{})
	old := startRestarting(t, socket, tools, upgrade, time.Minute, time.Minute)
	c := startClient(t, socket, shim.Options{ReconnectWait: 10 * time.Second})

	slow := c.callAsync(ctx, "slow")
	<-tools.started
	close(upgrade)
	select {
	case err := <-old.done:
		t.Fatalf("stopped during a call: %v", err)
	case <-time.After(200 * time.Millisecond):
	}
	close(tools.release)
	require.Equal(t, "old", answer(t, slow)["build"])
	require.ErrorIs(t, old.stopped(t), engine.ErrRestart)
}

func TestACallStillRunningAfterTheDrainWaitIsCancelled(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	socket := shortDir(t) + "/bot.sock"
	tools := newRestartTools("old")
	upgrade := make(chan struct{})
	old := startRestarting(t, socket, tools, upgrade, 10*time.Millisecond, 100*time.Millisecond)
	c := startClient(t, socket, shim.Options{ReconnectWait: 10 * time.Second})

	slow := c.callAsync(ctx, "slow")
	<-tools.started
	close(upgrade)
	require.ErrorIs(t, old.stopped(t), engine.ErrRestart)
	require.True(t, tools.cancelled.Load(), "its context was cancelled, so its transaction rolls back")
	body := answer(t, slow)
	require.NotEqual(t, "old", body["build"], "%v", body)
}

func TestStoppingTheEngineDuringTheIdleWaitIsAPlainStop(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	socket := shortDir(t) + "/bot.sock"
	tools := newRestartTools("old")
	upgrade := make(chan struct{})
	old := startRestarting(t, socket, tools, upgrade, time.Minute, time.Minute)
	c := startClient(t, socket, shim.Options{ReconnectWait: 10 * time.Second})
	slow := c.callAsync(ctx, "slow")
	<-tools.started
	close(upgrade)
	time.Sleep(50 * time.Millisecond)
	old.cancel()
	require.NoError(t, old.stopped(t))
	_ = slow
}

func TestStoppingTheEngineDuringTheDrainIsAPlainStop(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	socket := shortDir(t) + "/bot.sock"
	tools := newRestartTools("old")
	upgrade := make(chan struct{})
	// The gate closes at once (10 ms) while slow runs; the drain waits.
	old := startRestarting(t, socket, tools, upgrade, 10*time.Millisecond, time.Minute)
	c := startClient(t, socket, shim.Options{ReconnectWait: 10 * time.Second})
	slow := c.callAsync(ctx, "slow")
	<-tools.started
	close(upgrade)
	time.Sleep(100 * time.Millisecond)
	old.cancel()
	require.NoError(t, old.stopped(t), "a stop, so the new binary is not run")
	_ = slow
}

// An engine restart onto the same tool set does not tell the client the
// list changed.
func TestARestartOntoTheSameToolsSendsNoListChanged(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	socket := shortDir(t) + "/bot.sock"
	upgrade := make(chan struct{})
	old := startRestarting(t, socket, newRestartTools("old"), upgrade, time.Minute, time.Minute)
	c := startClient(t, socket, shim.Options{ReconnectWait: 10 * time.Second})
	require.Equal(t, "old", c.call(ctx, "write")["build"])
	close(upgrade)
	require.ErrorIs(t, old.stopped(t), engine.ErrRestart)
	startRestarting(t, socket, newRestartTools("new"), make(chan struct{}), time.Minute, time.Minute)
	require.Equal(t, "new", c.call(ctx, "write")["build"])
	select {
	case <-c.changed:
		t.Fatal("tools/list_changed for an unchanged list")
	case <-time.After(300 * time.Millisecond):
	}
}

// The engine dies during a call: a write may have run, so it is answered
// as abandoned and never sent again; a read is sent once more, to the
// engine that comes back.
func TestACallTheEngineDroppedIsAbandonedUnlessItOnlyReads(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	for _, tc := range []struct {
		tool   string
		resent bool
	}{{"write", false}, {"query", true}} {
		socket := shortDir(t) + "/bot.sock"
		var runs atomic.Int32
		started := make(chan struct{}, 2)
		hung := make(chan struct{})
		t.Cleanup(func() { close(hung) })
		blocking := func(build string) mcpserver.Tool {
			return mcpserver.Tool{Name: tc.tool, Call: func(cctx context.Context, _ json.RawMessage) (any, error) {
				runs.Add(1)
				started <- struct{}{}
				if build == "old" {
					<-hung // a crash: the call never answers
					return nil, cctx.Err()
				}
				return map[string]string{"build": build}, nil
			}}
		}
		serve := func(build string) context.CancelFunc {
			a := engine.Agent{Name: "bot", UID: myUID(), SocketPath: socket, Server: mcpServer{mcpserver.NewServer(mcpserver.Info{Version: build}, blocking(build))}}
			ectx, cancel := context.WithCancel(context.Background())
			go func() { _ = engine.New(slog.New(slog.DiscardHandler), engineos.OS{}, []engine.Agent{a}).Serve(ectx) }()
			t.Cleanup(cancel)
			waitListening(t, socket)
			return cancel
		}
		kill := serve("old")
		c := startClient(t, socket, shim.Options{ReconnectWait: 10 * time.Second})
		got := c.callAsync(ctx, tc.tool)
		<-started
		kill()
		time.Sleep(100 * time.Millisecond)
		serve("new")
		body := answer(t, got)
		if tc.resent {
			require.Equal(t, "new", body["build"], "%v", body)
			require.EqualValues(t, 2, runs.Load())
			continue
		}
		require.Equal(t, true, body["isError"], "%v", body)
		require.Contains(t, body["message"], "abandoned")
		require.EqualValues(t, 1, runs.Load(), "a write is never sent twice")
	}
}

// syncBuffer is a log sink the engine's goroutines and the test share.
type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func TestTheRestartLogSaysWhetherTheBinaryOrTheConfigChanged(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		reload bool
		want   string
		not    string
	}{
		"new binary":     {false, "a new basalt binary is installed", "config changed"},
		"changed config": {true, "the engine config changed", "new basalt binary"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			socket := shortDir(t) + "/bot.sock"
			a := engine.Agent{Name: "bot", UID: myUID(), SocketPath: socket, Server: mcpServer{newRestartTools("x").server()}}
			var logs syncBuffer
			reloading := make(chan struct{})
			e := engine.New(slog.New(slog.NewTextHandler(&logs, nil)), engineos.OS{}, []engine.Agent{a}).WithRestart(engine.Restart{
				Upgrade: func(context.Context) error {
					if tc.reload {
						close(reloading)
					}
					return nil
				},
				Reloading: reloading,
				IdleWait:  time.Minute, DrainWait: time.Minute,
			})
			ctx, cancel := context.WithCancel(context.Background())
			t.Cleanup(cancel)
			require.ErrorIs(t, e.Serve(ctx), engine.ErrRestart)
			require.Contains(t, logs.String(), tc.want)
			require.NotContains(t, logs.String(), tc.not)
		})
	}
}
