package pgdial

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
)

// The answers to a login that refuse its credential: SQLSTATE class 28
// (invalid_password 28P01, invalid_authorization_specification 28000), and
// a pooler's internal_error for a user it does not know (Supabase's
// Supavisor), as setup.LoginRefused reads them.
const (
	sqlstateInvalidPassword = "28P01"
	sqlstateClassAuth       = "28"
	sqlstateInternal        = "XX000"
	poolerNoTenant          = "Tenant or user not found"
)

// maxRefused bounds the refused credentials a gate keeps: the oldest goes
// first.
const maxRefused = 8

// LoginStore keeps a gate's refused credentials, as keyed hashes, across
// engine restarts (internal/app gives the agent's file in the engine's
// state directory). Sum is the store's keyed hash (HMAC-SHA256 under a key
// of the engine's own) of a credential; Load of a store with nothing is no
// error.
type LoginStore interface {
	Sum(b []byte) (string, error)
	Load() ([]string, error)
	Save(keys []string) error
}

// LoginGate is one agent's login rule on the database relay (CONTRACT.md,
// Database relay, Probing and the first login). The relay cannot tell a
// failed login from a good one, and some hosts ban an address after two
// wrong passwords, an address every relay user shares. So every login
// through the relay waits its turn, one at a time, until the one before
// got the database's answer; and a credential the database refused is
// never sent again: every later connection with it fails at once with
// 28P01, without dialing. A new password (the person's fix) logs in again.
// A class 28 refusal is kept, as a keyed hash, in the agent's LoginStore,
// so an engine restart does not send it again either; a pooler's
// unknown-user answer, which a pooler may give for a moment, is kept in
// memory only. A login that succeeds clears them all, since the credential
// changed.
//
// The gate reads the login's answer from the server's messages after TLS,
// through the connection's frontend, so it never needs pgx to say why a
// connect failed and the connection stays pgx's own TLS connection. Make
// one with NewLoginGate, one per agent for the engine's run, so a rebuilt
// pool keeps it.
type LoginGate struct {
	slot  chan struct{}
	store LoginStore

	mu sync.Mutex
	// refused are the credentials the database refused, the oldest first.
	refused []refusal
	// memOnly: the store could not hash once, so the gate keeps its
	// in-memory hash for the run and a refusal recorded under it keeps
	// matching.
	memOnly bool
}

// refusal is one refused credential: its key, and whether it is kept in
// the store.
type refusal struct {
	key  string
	kept bool
}

// NewLoginGate is an agent's LoginGate, with the refused credentials store
// holds (nil: in memory only).
func NewLoginGate(store LoginStore) *LoginGate {
	g := &LoginGate{slot: make(chan struct{}, 1), store: store}
	if store == nil {
		return g
	}
	keys, err := store.Load()
	if err != nil {
		// An unreadable store refuses nothing it cannot read; the next
		// refusal writes it anew.
		return g
	}
	for _, k := range keys {
		g.refused = append(g.refused, refusal{key: k, kept: true})
	}
	if len(g.refused) > maxRefused {
		g.refused = g.refused[len(g.refused)-maxRefused:]
	}
	return g
}

// key stands for user's password without holding it: the store's keyed
// hash, or, with no store or once it could not hash, a hash kept in memory
// only for the run (an unsalted hash never reaches a file).
func (g *LoginGate) key(user, password string) string {
	b := []byte("basalt-relay-login\x00" + user + "\x00" + password)
	g.mu.Lock()
	memOnly := g.memOnly
	g.mu.Unlock()
	if g.store != nil && !memOnly {
		if sum, err := g.store.Sum(b); err == nil {
			return sum
		}
		g.mu.Lock()
		g.memOnly = true
		g.mu.Unlock()
	}
	sum := sha256.Sum256(b)
	return "mem:" + hex.EncodeToString(sum[:])
}

// errLoginRejected is a connection the gate refuses without dialing: the
// database refused this credential through the relay before. It is a
// *pgconn.PgError with the code of a refused password, so every reader of
// a refused login (status's CREDENTIAL_REJECTED) reads it as one.
func errLoginRejected() error {
	return &pgconn.PgError{
		Severity: "FATAL", Code: sqlstateInvalidPassword,
		Message: "the database refused this credential through the database relay; the engine does not send it again until the agent's credential changes",
	}
}

// isRefused reports whether the database refused key's credential.
func (g *LoginGate) isRefused(key string) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	for _, r := range g.refused {
		if r.key == key {
			return true
		}
	}
	return false
}

// record notes the database's answer to key's login, and saves the kept
// refusals when they changed.
func (g *LoginGate) record(key string, answer int) {
	g.mu.Lock()
	switch {
	case answer == loginRejected || answer == loginRejectedForNow:
		for _, r := range g.refused {
			if r.key == key {
				g.mu.Unlock()
				return
			}
		}
		kept := answer == loginRejected && !strings.HasPrefix(key, "mem:")
		g.refused = append(g.refused, refusal{key: key, kept: kept})
		if len(g.refused) > maxRefused {
			g.refused = g.refused[1:]
		}
		if !kept {
			g.mu.Unlock()
			return
		}
	case answer == loginOK && len(g.refused) > 0:
		g.refused = nil
	default:
		g.mu.Unlock()
		return
	}
	var keys []string
	for _, r := range g.refused {
		if r.kept {
			keys = append(keys, r.key)
		}
	}
	g.mu.Unlock()
	if g.store != nil {
		// A store that cannot be written keeps the refusal in memory.
		_ = g.store.Save(keys)
	}
}

// install puts the gate on cfg, one new connection's config on the relay
// path: its dial waits its turn, and the server's messages after TLS are
// read for the login's answer. With record unset the answer is only read
// for the turn (a .pending credential, expected to be refused until the
// person runs its code). The credential is read when the connection dials,
// after every BeforeConnect set it.
func (g *LoginGate) install(cfg *pgconn.Config, record bool) {
	a := &loginAttempt{gate: g, record: record}
	dial := cfg.DialFunc
	cfg.DialFunc = func(ctx context.Context, network, addr string) (net.Conn, error) {
		return a.dial(ctx, dial, network, addr, func() string { return g.key(cfg.User, cfg.Password) })
	}
	build := cfg.BuildFrontend
	if build == nil {
		build = pgproto3.NewFrontend
	}
	cfg.BuildFrontend = func(r io.Reader, w io.Writer) *pgproto3.Frontend {
		return build(&loginWatch{r: r, a: a}, w)
	}
}

// loginAttempt is one connection's login under the gate.
type loginAttempt struct {
	gate   *LoginGate
	record bool
	key    string
	held   bool
	once   sync.Once

	mu sync.Mutex
	// dialed: the login's own dial happened. A later dial through the same
	// config (pgx's CancelRequest) is not a login and takes no turn.
	dialed bool
}

// The answers a login can end with, as the gate reads them.
const (
	loginUnknown = iota
	loginOK
	// loginRejected: a class 28 refusal, kept in the store.
	loginRejected
	// loginRejectedForNow: a pooler's unknown-user answer, kept in memory.
	loginRejectedForNow
)

func (a *loginAttempt) dial(ctx context.Context, dial pgconn.DialFunc, network, addr string, keyOf func() string) (net.Conn, error) {
	a.mu.Lock()
	again := a.dialed
	a.dialed = true
	a.mu.Unlock()
	if again {
		// Not a login: never wait for a turn the login itself may hold.
		return dial(ctx, network, addr)
	}
	g, key := a.gate, keyOf()
	if g.isRefused(key) {
		return nil, errLoginRejected()
	}
	select {
	case g.slot <- struct{}{}:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	// The login before this one may have been refused while it waited.
	if g.isRefused(key) {
		<-g.slot
		return nil, errLoginRejected()
	}
	a.key, a.held = key, true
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
		if a.record {
			a.gate.record(a.key, answer)
		}
		if a.held {
			<-a.gate.slot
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

// loginWatch reads the server's messages after TLS, as the frontend reads
// them, until the login's answer: AuthenticationOk, or an ErrorResponse.
// It changes no byte.
type loginWatch struct {
	r io.Reader
	a *loginAttempt

	mu       sync.Mutex
	buf      []byte
	finished bool
}

func (w *loginWatch) Read(p []byte) (int, error) {
	n, err := w.r.Read(p)
	if n > 0 {
		w.see(p[:n])
	}
	return n, err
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
		return refusalOf(errorField(body, 'C'), errorField(body, 'M')), 1 + size, false
	}
	return -1, 1 + size, false
}

// refusalOf is the answer an error with code and message gives the login:
// loginRejected for any class 28 code, loginRejectedForNow for a pooler
// that does not know the user (which it may say for a moment), and
// loginUnknown for anything else.
func refusalOf(code, message string) int {
	switch {
	case strings.HasPrefix(code, sqlstateClassAuth):
		return loginRejected
	case code == sqlstateInternal && strings.Contains(message, poolerNoTenant):
		return loginRejectedForNow
	}
	return loginUnknown
}

// errorField is the field named field of an ErrorResponse's body.
func errorField(body []byte, field byte) string {
	for len(body) > 0 && body[0] != 0 {
		name := body[0]
		end := bytes.IndexByte(body[1:], 0)
		if end < 0 {
			return ""
		}
		if name == field {
			return string(body[1 : 1+end])
		}
		body = body[2+end:]
	}
	return ""
}
