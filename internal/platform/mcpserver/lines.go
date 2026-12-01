package mcpserver

import (
	"bytes"
	"context"
	"io"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
)

// LineSession serves MCP on lines handed to it one at a time, as one
// connection with an open gate and no hello: the MCP shim answers with it
// the lines its engine cannot take. Its first request decides how the
// session starts, as on a connection (an initialize or a 2026-07-28 request
// starts its own; anything else starts as if initialize had been answered).
// A session that ended is replaced by a new one on the next line.
type LineSession struct {
	s   *Server
	out io.Writer

	mu      sync.Mutex
	f       *front
	answers *answerLog
}

// Lines returns a session that writes its answers to out. Its session is
// made on the first line.
func (s *Server) Lines(out io.Writer) *LineSession {
	return &LineSession{s: s, out: out}
}

// ServeLine handles one JSON-RPC message and returns once the answers to
// its requests are written to out; at once for a notification. It returns
// ctx.Err() when ctx ends first. Calls are served one at a time.
func (l *LineSession) ServeLine(ctx context.Context, line []byte) error {
	line = bytes.TrimSpace(line)
	if len(line) == 0 {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil || l.f.hasEnded() {
		l.start(ctx)
	}
	l.answers.reset()
	if err := l.f.line(ctx, line); err != nil {
		return err
	}
	return l.answers.wait(ctx, l.f.piped, l.f.ended)
}

// Close ends the session once every request handed to it is answered. When
// ctx ends first, the calls still running are cancelled and Close returns
// ctx.Err().
func (l *LineSession) Close(ctx context.Context) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	l.f.close(ctx)
	l.f = nil
	return ctx.Err()
}

// start makes a new front, closing an ended one.
func (l *LineSession) start(ctx context.Context) {
	if l.f != nil {
		l.f.close(ctx)
	}
	l.f = l.s.newFront(l.out, openGate{})
	l.f.negotiates = false
	l.answers = newAnswerLog()
	l.f.wrote = l.answers.add
}

// hasEnded reports whether the front's SDK session was made and has ended.
func (f *front) hasEnded() bool {
	if f.ended == nil {
		return false
	}
	select {
	case <-f.ended:
		return true
	default:
		return false
	}
}

// answerLog holds the ids of the answers written to out since the last
// reset, for the one ServeLine waiting on them.
type answerLog struct {
	mu   sync.Mutex
	ids  map[jsonrpc.ID]bool
	more chan struct{} // gets a value after each answer
}

func newAnswerLog() *answerLog {
	return &answerLog{ids: map[jsonrpc.ID]bool{}, more: make(chan struct{}, 1)}
}

// add notes the answers written.
func (a *answerLog) add(resps []*jsonrpc.Response) {
	if len(resps) == 0 {
		return
	}
	a.mu.Lock()
	for _, r := range resps {
		a.ids[r.ID] = true
	}
	a.mu.Unlock()
	select {
	case a.more <- struct{}{}:
	default:
	}
}

// reset forgets the answers noted so far.
func (a *answerLog) reset() {
	a.mu.Lock()
	clear(a.ids)
	a.mu.Unlock()
	select {
	case <-a.more:
	default:
	}
}

// has reports whether every id in ids is answered.
func (a *answerLog) has(ids []jsonrpc.ID) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, id := range ids {
		if !a.ids[id] {
			return false
		}
	}
	return true
}

// wait returns once every id in ids is answered, with errSessionEnded when
// the session ended first, or ctx.Err().
func (a *answerLog) wait(ctx context.Context, ids []jsonrpc.ID, ended <-chan struct{}) error {
	for !a.has(ids) {
		select {
		case <-a.more:
		case <-ended:
			if a.has(ids) {
				return nil
			}
			return errSessionEnded
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}
