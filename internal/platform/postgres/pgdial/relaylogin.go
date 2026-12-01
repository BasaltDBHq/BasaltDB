package pgdial

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"net"
	"sync"

	"github.com/jackc/pgx/v5/pgconn"
)

// sqlstateInvalidPassword is the database refusing a login's password.
const sqlstateInvalidPassword = "28P01"

// LoginGate is one agent's first-login rule on the database relay
// (CONTRACT.md, Database relay, Probing and the first login). The relay
// cannot tell a failed login from a good one, and some hosts ban an
// address after two wrong passwords, an address every relay user shares.
// So until a login with the agent's password succeeded, the pool's
// connections log in one at a time, each waiting for the one before to
// get its answer; and a password the database refused (28P01) is never
// sent again: every later connection with it fails at once with the same
// 28P01, without dialing. A new password (the person's fix) logs in again,
// one at a time; an engine restart forgets everything.
//
// The gate reads the login's answer from the connection's own bytes after
// TLS, so it never needs pgx to say why a connect failed. Make one with
// NewLoginGate, one per agent for the engine's run, so a rebuilt pool keeps
// it. Only the agent's pool logs in through it (PoolConfig). The engine's
// single connections (ConnectEngine) only read it: one with a password the
// pool's login was refused for fails at once, and their own refusals are
// not recorded (a .pending credential's password is expected to fail until
// the person runs its code).
type LoginGate struct {
	slot chan struct{}

	mu sync.Mutex
	// proven is the password whose login succeeded, rejected the one the
	// database refused, each as loginKey.
	proven, rejected [sha256.Size]byte
}

// NewLoginGate is an agent's LoginGate.
func NewLoginGate() *LoginGate { return &LoginGate{slot: make(chan struct{}, 1)} }

// loginKey stands for user's password without holding it.
func loginKey(user, password string) [sha256.Size]byte {
	return sha256.Sum256([]byte("basalt-relay-login\x00" + user + "\x00" + password))
}

// errLoginRejected is a connection the gate refuses without dialing: the
// database refused this password through the relay before. It is a
// *pgconn.PgError with the database's own code, so every reader of a
// refused login (status's CREDENTIAL_REJECTED) reads it as one.
func errLoginRejected() error {
	return &pgconn.PgError{
		Severity: "FATAL", Code: sqlstateInvalidPassword,
		Message: "the database refused this password through the database relay; the engine does not send it again until the agent's credential changes or the engine restarts",
	}
}

// refused reports whether the database refused user's password through
// the relay.
func (g *LoginGate) refused(user, password string) bool {
	_, rejected := g.state(loginKey(user, password))
	return rejected
}

func (g *LoginGate) state(key [sha256.Size]byte) (proven, rejected bool) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.proven == key, g.rejected == key
}

// install puts the gate on cfg, one new connection's config on the relay
// path: its dial waits its turn, and the bytes after TLS are read for the
// login's answer. The password is read when the connection dials, after
// every BeforeConnect set it.
func (g *LoginGate) install(cfg *pgconn.Config) {
	a := &loginAttempt{gate: g}
	dial := cfg.DialFunc
	cfg.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return a.dial(ctx, dial, network, addr, loginKey(cfg.User, cfg.Password))
	}
	after := cfg.AfterNetConnect
	cfg.AfterNetConnect = func(ctx context.Context, c *pgconn.Config, conn net.Conn) (net.Conn, error) {
		if after != nil {
			var err error
			if conn, err = after(ctx, c, conn); err != nil {
				return nil, err
			}
		}
		return &loginWatch{Conn: conn, a: a}, nil
	}
}

// loginAttempt is one connection's login under the gate.
type loginAttempt struct {
	gate *LoginGate
	key  [sha256.Size]byte
	held bool
	once sync.Once
}

// The answers a login can end with, as the gate reads them.
const (
	loginUnknown = iota
	loginOK
	loginRejected
)

func (a *loginAttempt) dial(ctx context.Context, dial pgconn.DialFunc, network, addr string, key [sha256.Size]byte) (net.Conn, error) {
	g := a.gate
	proven, rejected := g.state(key)
	switch {
	case rejected:
		return nil, errLoginRejected()
	case !proven:
		select {
		case g.slot <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		// The login before this one may have answered while it waited.
		proven, rejected = g.state(key)
		switch {
		case rejected:
			<-g.slot
			return nil, errLoginRejected()
		case proven:
			<-g.slot
		default:
			a.held = true
		}
	}
	a.key = key
	c, err := dial(ctx, network, addr)
	if err != nil {
		a.done(loginUnknown)
		return nil, err
	}
	return &gateConn{Conn: c, a: a}, nil
}

// done records the login's answer once and gives the turn on.
func (a *loginAttempt) done(answer int) {
	a.once.Do(func() {
		g := a.gate
		g.mu.Lock()
		switch answer {
		case loginOK:
			g.proven = a.key
		case loginRejected:
			g.rejected = a.key
		}
		g.mu.Unlock()
		if a.held {
			<-g.slot
		}
	})
}

// gateConn is the dialed connection: closing it before the login answered
// gives the turn on.
type gateConn struct {
	net.Conn
	a *loginAttempt
}

func (c *gateConn) Close() error {
	err := c.Conn.Close()
	c.a.done(loginUnknown)
	return err
}

// loginWatchMax bounds what the watch keeps of one message: a login's
// answers are small, and a longer one ends the watch.
const loginWatchMax = 64 << 10

// loginWatch reads the server's messages after TLS until the login's
// answer: AuthenticationOk, or an ErrorResponse. It changes no byte.
type loginWatch struct {
	net.Conn
	a *loginAttempt

	mu       sync.Mutex
	buf      []byte
	finished bool
}

func (w *loginWatch) Read(p []byte) (int, error) {
	n, err := w.Conn.Read(p)
	if n > 0 {
		w.see(p[:n])
	}
	return n, err
}

func (w *loginWatch) Close() error {
	err := w.Conn.Close()
	w.a.done(loginUnknown)
	return err
}

// see takes the next bytes the server sent and reads the messages they
// complete.
func (w *loginWatch) see(b []byte) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.finished {
		return
	}
	w.buf = append(w.buf, b...)
	for {
		answer, used, more := loginAnswer(w.buf)
		switch {
		case more && len(w.buf) <= loginWatchMax:
			return
		case more:
			answer = loginUnknown
		case answer < 0:
			w.buf = w.buf[used:]
			continue
		}
		w.finished, w.buf = true, nil
		w.a.done(answer)
		return
	}
}

// loginAnswer reads the first message in b. more: b does not hold it all
// yet. Otherwise used is its length and answer is the login's answer, or
// -1 for a message that answers nothing (a SASL step, a parameter).
func loginAnswer(b []byte) (answer, used int, more bool) {
	// A message is its type byte, then its length, which counts itself.
	const lenBytes, header = 4, 5
	if len(b) < header {
		return 0, 0, true
	}
	size := int(binary.BigEndian.Uint32(b[1:header]))
	if size < lenBytes {
		return loginUnknown, len(b), false
	}
	if len(b) < 1+size {
		return 0, 0, true
	}
	body := b[header : 1+size]
	switch b[0] {
	case 'R':
		// AuthenticationOk is code 0; any other code is a step.
		if len(body) >= lenBytes && binary.BigEndian.Uint32(body) == 0 {
			return loginOK, 1 + size, false
		}
		return -1, 1 + size, false
	case 'E':
		if errorCode(body) == sqlstateInvalidPassword {
			return loginRejected, 1 + size, false
		}
		return loginUnknown, 1 + size, false
	}
	return -1, 1 + size, false
}

// errorCode is the SQLSTATE (field C) of an ErrorResponse's body.
func errorCode(body []byte) string {
	for len(body) > 0 && body[0] != 0 {
		field := body[0]
		end := 1
		for end < len(body) && body[end] != 0 {
			end++
		}
		if field == 'C' {
			return string(body[1:end])
		}
		if end >= len(body) {
			break
		}
		body = body[end+1:]
	}
	return ""
}
