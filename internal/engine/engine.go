// Package engine is the edge engine: one service per machine, running as its
// own OS user, serving each agent MCP over that agent's own Unix socket
// (owner decision #2). A connection is served only when the peer's OS user
// is the one configured for the agent; the agent's MCP client reaches the
// socket through the stdio shim and never holds a database credential.
package engine

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"

	"github.com/basaltdbhq/basaltdb/internal/lib/peercred"
)

// Agent is one agent the engine serves on its own socket.
type Agent struct {
	Name string
	// UID is the only peer uid allowed on the socket.
	UID        uint32
	SocketPath string
	Server     Server
}

// PeerUIDFunc reads the uid of a connection's peer.
type PeerUIDFunc func(*net.UnixConn) (uint32, error)

// Engine serves agents over their sockets.
type Engine struct {
	log     *slog.Logger
	sockets Sockets
	agents  []Agent
	peerUID PeerUIDFunc

	restart Restart
	gate    *CallGate
}

// New returns an engine for agents, listening on their sockets through s.
// It panics on a nil logger or s, no agents, or an agent without a socket
// or server.
func New(log *slog.Logger, s Sockets, agents []Agent) *Engine {
	if log == nil || s == nil || len(agents) == 0 {
		panic("engine: logger, sockets and at least one agent required")
	}
	for _, a := range agents {
		if a.Name == "" || a.SocketPath == "" || a.Server == nil {
			panic("engine: agent needs a name, a socket path and a server")
		}
	}
	return &Engine{log: log, sockets: s, agents: agents, peerUID: peercred.UID, gate: NewCallGate()}
}

// Serve listens on every agent's socket and serves connections until ctx is
// done, then closes the listeners and open connections and removes the
// socket files.
// WithRestart turns on the restart onto a new binary: when o.Upgrade
// returns, Serve stops between calls and returns ErrRestart.
func (e *Engine) WithRestart(o Restart) *Engine {
	e.restart = o.withDefaults()
	return e
}

// Serve serves every agent's socket until ctx is done, then returns nil.
// With WithRestart, it returns ErrRestart once it stopped for an upgrade.
func (e *Engine) Serve(ctx context.Context) error {
	listeners := make([]*net.UnixListener, 0, len(e.agents))
	var closeOnce sync.Once
	closeAll := func() {
		closeOnce.Do(func() {
			for _, ln := range listeners {
				ln.Close()
			}
		})
	}
	for _, a := range e.agents {
		ln, err := e.sockets.ListenSocket(a.SocketPath)
		if err != nil {
			closeAll()
			return fmt.Errorf("agent %s: %w", a.Name, err)
		}
		listeners = append(listeners, ln)
		e.log.Info("serving agent", "agent", a.Name, "socket", a.SocketPath, "uid", a.UID)
	}

	stopped := ctx // the caller's: done means stop, never restart
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// draining ends when the engine stops taking calls for a restart: each
	// socket's server then shuts down once its calls are answered.
	draining, drain := context.WithCancel(context.Background())
	defer drain()
	var wg sync.WaitGroup
	for i, a := range e.agents {
		wg.Go(func() { e.serveAgent(ctx, draining, a, listeners[i]) })
	}
	served := make(chan struct{})
	go func() { wg.Wait(); close(served) }()
	if !e.awaitUpgrade(ctx) {
		closeAll()
		<-served
		return nil
	}
	e.log.Info(e.restartCause())
	if !e.gate.closeWhenIdle(ctx, e.restart.IdleWait) {
		closeAll()
		<-served
		return nil
	}
	drain()
	e.finishDrain(ctx, cancel, served)
	closeAll()
	if stopped.Err() != nil {
		// Stopped during the drain: a stop, not a restart.
		return nil
	}
	return ErrRestart
}

// WithGate makes the engine share g with the other servers whose requests
// a restart waits for (the person socket, page sessions).
func (e *Engine) WithGate(g *CallGate) *Engine {
	e.gate = g
	return e
}

// restartCause is the log line of a restart: a changed config or a new
// binary.
func (e *Engine) restartCause() string {
	select {
	case <-e.restart.Reloading:
		return "the engine config changed: serving it again between calls"
	default:
		return "a new basalt binary is installed: restarting onto it between calls"
	}
}

// awaitUpgrade reports whether the engine should restart onto a new binary
// (true) or ctx ended first (false).
func (e *Engine) awaitUpgrade(ctx context.Context) bool {
	if e.restart.Upgrade != nil && e.restart.Upgrade(ctx) == nil && ctx.Err() == nil {
		return true
	}
	<-ctx.Done()
	return false
}

// finishDrain waits for every call and connection to end, up to DrainWait,
// then cancels what still runs: a call, or a peer stalled mid-request.
func (e *Engine) finishDrain(ctx context.Context, cancel context.CancelFunc, served <-chan struct{}) {
	wctx, stop := context.WithTimeout(ctx, e.restart.DrainWait)
	defer stop()
	// Person requests and page sessions are counted by the gate too.
	if e.gate.waitIdle(wctx) {
		select {
		case <-served:
			return
		case <-wctx.Done():
		}
	}
	if ctx.Err() == nil {
		e.log.Warn("calls and connections still open after the drain wait are cancelled for the restart", "wait", e.restart.DrainWait)
	}
	cancel()
	<-served
}

// serveAgent serves a's socket until ctx ends, or until draining ends and
// its calls are answered.
func (e *Engine) serveAgent(ctx, draining context.Context, a Agent, ln *net.UnixListener) {
	err := a.Server.ServeSocket(ctx, draining, ln, e.peerCheck(a), e.gate)
	if err != nil && ctx.Err() == nil && !errors.Is(err, net.ErrClosed) {
		e.log.Error("serving agent socket", "agent", a.Name, "err", err)
	}
}

// peerCheck admits a connection whose peer is a's OS user, and refuses any
// other with a message that says who may use the socket.
func (e *Engine) peerCheck(a Agent) func(*net.UnixConn) string {
	return func(conn *net.UnixConn) string {
		uid, err := e.peerUID(conn)
		if err != nil {
			e.log.Warn("refused connection: no peer credentials", "agent", a.Name, "err", err)
			return "the basalt engine refused this connection: it could not read the peer's OS user"
		}
		if uid == a.UID {
			return ""
		}
		e.log.Warn("refused connection from another OS user", "agent", a.Name, "peerUid", uid, "wantUid", a.UID)
		return fmt.Sprintf("the basalt engine refused this connection: the socket of agent %q serves only that agent's OS user "+
			"(osUser in the engine config), and this process runs as uid %d. Start the MCP client as the agent's OS user, "+
			"or ask the person to set the agent's osUser in the engine config", a.Name, uid)
	}
}
