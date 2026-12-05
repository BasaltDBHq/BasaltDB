package pgdial

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/basaltdbhq/basaltdb/internal/lib/strictjson"
)

func writeJSON(ctx context.Context, ws *websocket.Conn, msg any) error {
	data, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	return relayError(ws.Write(ctx, websocket.MessageText, data))
}

// readJSON reads one text message into v, refusing a binary message, a
// field v does not name and anything after the JSON value.
func readJSON(ctx context.Context, ws *websocket.Conn, v any) error {
	typ, data, err := ws.Read(ctx)
	if err != nil {
		return relayError(err)
	}
	if typ != websocket.MessageText {
		return errRelayProtocol
	}
	if strictjson.Decode(data, v) != nil {
		return errRelayProtocol
	}
	return nil
}

// relayChunk is the most one read from the socket hands on at a time.
const relayChunk = 32 << 10

// relayBacklog is how many chunks wait for pgx to read them before the
// socket is read no further.
const relayBacklog = 8

// relayConn is a relay socket after READY as pgx's net.Conn: each binary
// message carries the Postgres connection's bytes, unframed. A goroutine
// reads the socket all the time, so the relay's pings are answered while
// the connection sits idle in the pool; it stops reading only while pgx
// has relayBacklog chunks it has not read.
type relayConn struct {
	ws   *websocket.Conn
	host string
	// observe, when set, is told of a close code the relay sends after
	// READY: a relay that could not reach the database closes then. The
	// close at the grant's own exp is routine and not told (expiryClose).
	observe func(error)
	// opened is when the relay answered READY, and expires the exp of the
	// grant the connection opened with: the relay closes the connection
	// then, and the pool retires it a little before (retiring).
	opened, expires time.Time
	// active is the last time bytes crossed the socket, Unix nanoseconds.
	active atomic.Int64
	ctx    context.Context
	cancel context.CancelFunc

	// in carries the chunks the socket brought; it is closed, after err is
	// set, when the socket ends.
	in  chan []byte
	err error

	readMu  sync.Mutex
	pending []byte

	deadlineMu    sync.Mutex
	readDeadline  time.Time
	writeDeadline time.Time
	// readWake is closed and replaced when the read deadline changes.
	readWake chan struct{}

	closeOnce sync.Once
}

// wallNow is the time the relay's grant decisions compare (retiring,
// expiryClose, the idle sweep): wall time only. Go's monotonic reading
// stops while the computer sleeps or its VM is paused, and a pause must
// count against a grant's life.
func wallNow() time.Time { return time.Now().Round(0) }

func newRelayConn(ws *websocket.Conn, host string, observe func(error), expires time.Time) *relayConn {
	// The socket outlives the dial's context: it is the pool's connection
	// until Close.
	ctx, cancel := context.WithCancel(context.Background())
	ws.SetReadLimit(-1)
	c := &relayConn{
		ws: ws, host: host, observe: observe, opened: wallNow(), expires: expires.Round(0),
		ctx: ctx, cancel: cancel, in: make(chan []byte, relayBacklog), readWake: make(chan struct{}),
	}
	c.active.Store(c.opened.UnixNano())
	go c.pump()
	return c
}

func (c *relayConn) pump() {
	c.err = c.readAll()
	var closed *RelayClosedError
	if c.observe != nil && errors.As(c.err, &closed) && closed.Name() != "" && !c.expiryClose(closed, wallNow()) {
		c.observe(c.err)
	}
	close(c.in)
}

func (c *relayConn) readAll() error {
	for {
		typ, r, err := c.ws.Reader(c.ctx)
		if err != nil {
			if c.ctx.Err() != nil {
				return net.ErrClosed
			}
			return relayError(err)
		}
		if typ != websocket.MessageBinary {
			_ = c.ws.CloseNow()
			return errRelayProtocol
		}
		for {
			b := make([]byte, relayChunk)
			n, err := r.Read(b)
			if n > 0 {
				c.active.Store(time.Now().UnixNano())
				select {
				case c.in <- b[:n]:
				case <-c.ctx.Done():
					return net.ErrClosed
				}
			}
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return relayError(err)
			}
		}
	}
}

func (c *relayConn) Read(p []byte) (int, error) {
	c.readMu.Lock()
	defer c.readMu.Unlock()
	for len(c.pending) == 0 {
		b, err := c.next()
		if err != nil {
			return 0, err
		}
		c.pending = b
	}
	n := copy(p, c.pending)
	c.pending = c.pending[n:]
	return n, nil
}

// next waits for the next chunk until the read deadline, which may change
// while it waits.
func (c *relayConn) next() ([]byte, error) {
	for {
		b, again, err := c.wait()
		if !again {
			return b, err
		}
	}
}

// wait is one wait of next, until a chunk, the end of the socket, the
// deadline, or a change of the deadline (again).
func (c *relayConn) wait() (b []byte, again bool, err error) {
	c.deadlineMu.Lock()
	deadline, wake := c.readDeadline, c.readWake
	c.deadlineMu.Unlock()
	var expired <-chan time.Time
	if !deadline.IsZero() {
		d := time.Until(deadline)
		if d <= 0 {
			return nil, false, os.ErrDeadlineExceeded
		}
		t := time.NewTimer(d)
		defer t.Stop()
		expired = t.C
	}
	select {
	case b, ok := <-c.in:
		if !ok {
			return nil, false, c.err
		}
		return b, false, nil
	case <-expired:
		return nil, false, os.ErrDeadlineExceeded
	case <-wake:
		return nil, true, nil
	}
}

func (c *relayConn) Write(p []byte) (int, error) {
	c.deadlineMu.Lock()
	deadline := c.writeDeadline
	c.deadlineMu.Unlock()
	ctx := c.ctx
	if !deadline.IsZero() {
		if !time.Now().Before(deadline) {
			return 0, os.ErrDeadlineExceeded
		}
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline)
		defer cancel()
	}
	if err := c.ws.Write(ctx, websocket.MessageBinary, p); err != nil {
		switch {
		case c.ctx.Err() != nil:
			return 0, net.ErrClosed
		case ctx.Err() != nil:
			return 0, os.ErrDeadlineExceeded
		}
		return 0, relayError(err)
	}
	return len(p), nil
}

// Close drops the socket at once: pgx has sent Terminate, and the relay
// frees the connection when the socket ends.
func (c *relayConn) Close() error {
	err := net.ErrClosed
	c.closeOnce.Do(func() {
		c.cancel()
		err = c.ws.CloseNow()
	})
	return err
}

func (c *relayConn) LocalAddr() net.Addr  { return relayAddr("engine") }
func (c *relayConn) RemoteAddr() net.Addr { return relayAddr(c.host) }

func (c *relayConn) SetDeadline(t time.Time) error {
	_ = c.SetReadDeadline(t)
	return c.SetWriteDeadline(t)
}

func (c *relayConn) SetReadDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.readDeadline = t
	close(c.readWake)
	c.readWake = make(chan struct{})
	return nil
}

func (c *relayConn) SetWriteDeadline(t time.Time) error {
	c.deadlineMu.Lock()
	defer c.deadlineMu.Unlock()
	c.writeDeadline = t
	return nil
}

// relayAddr names the relay a connection goes through.
type relayAddr string

func (a relayAddr) Network() string { return "database-relay" }
func (a relayAddr) String() string  { return string(a) }

// relayExpirySkew is how far before the grant's exp, by this machine's
// clock, a GRANT_EXPIRED close still counts as the close at the grant's
// expiry: the relay's clock may run ahead of the engine's.
const relayExpirySkew = time.Minute

// expiryClose reports whether closed, arriving at now, is the relay's
// routine close at the exp of the grant the connection opened with
// (CONTRACT.md, Database relay, The grant): not a failure, so status is not
// told. The pool opens the next connection with the renewed grant; a grant
// that was not renewed shows on that dial.
func (c *relayConn) expiryClose(closed *RelayClosedError, now time.Time) bool {
	return closed.GrantExpired() && !c.expires.IsZero() && !now.Before(c.expires.Add(-relayExpirySkew))
}
