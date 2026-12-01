package pgdial

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/lib/pgtls"
	"github.com/basaltdbhq/basaltdb/pkg/trustprofile"
)

// The reach probe and the first login through the relay (CONTRACT.md,
// Database relay, Probing and the first login, and Tests the relay path
// must pass).

// signaling wraps db so done is closed once it returns.
func signaling(db database) (database, chan struct{}) {
	done := make(chan struct{})
	return func(c net.Conn, s *seen) {
		defer close(done)
		db(c, s)
	}, done
}

func waitFor(t *testing.T, done chan struct{}) {
	t.Helper()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("the relay's database side did not finish")
	}
}

// The probe through the relay is a TLS handshake for the database host,
// verified against the built-in profile, and nothing after it: no startup
// message reaches the database. Channel binding comes from the host's
// shape.
func TestRelayProbeSendsNoStartupMessage(t *testing.T) {
	t.Parallel()
	for host, binding := range map[string]bool{relayDirect: true, relayPooler: false} {
		f := newRelayFixture(t)
		db, done := signaling(tlsDatabase(f.ca.leaf(t, host)))
		url, s := fakeRelay(t, f.keys, honestOpening, db)
		r := f.relay(t, host, 5432, url)
		got, err := relayHandshake(context.Background(), f.set, func(context.Context) *Relay { return r }, host, 5432)
		require.NoError(t, err, host)
		require.Equal(t, binding, got, host)
		waitFor(t, done)
		seen := s.get()
		require.Equal(t, 1, seen.sockets)
		require.True(t, seen.tlsDone, host)
		require.Equal(t, host, seen.sni, "the TLS server name is the database host")
		require.False(t, seen.startup, "%s: no startup message, so no login", host)
		require.False(t, seen.password, host)
	}
}

// A probe through the relay fails, with no startup message, on a
// certificate the profile does not verify and on a plain-text answer; and
// it dials nothing without a grant for the host and port.
func TestRelayProbeRefusals(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	db, done := signaling(tlsDatabase(newCA(t).leaf(t, relayDirect)))
	url, s := fakeRelay(t, f.keys, honestOpening, db)
	r := f.relay(t, relayDirect, 5432, url)
	src := func(context.Context) *Relay { return r }
	_, err := relayHandshake(context.Background(), f.set, src, relayDirect, 5432)
	require.True(t, CertificateNotVerified(err), "%v", err)
	waitFor(t, done)
	require.False(t, s.get().startup)

	_, err = relayHandshake(context.Background(), f.set, src, relayDirect, 6543)
	require.ErrorIs(t, err, ErrRelayNotGranted, "another port")
	_, err = relayHandshake(context.Background(), f.set, nil, relayDirect, 5432)
	require.ErrorIs(t, err, ErrRelayNotGranted, "no relay")
	require.Equal(t, 1, s.get().sockets, "neither dialed the relay")

	url, _ = fakeRelay(t, f.keys, honestOpening, func(c net.Conn, _ *seen) {
		defer func() { _ = c.Close() }()
		if readSSLRequest(c) {
			_, _ = c.Write([]byte{'N'})
		}
	})
	plain := f.relay(t, relayDirect, 5432, url)
	_, err = relayHandshake(context.Background(), f.set, func(context.Context) *Relay { return plain }, relayDirect, 5432)
	require.ErrorIs(t, err, pgtls.ErrNoTLS)
}

// A relay that could not reach the database closes with
// DATABASE_UNREACHABLE after READY, when the SSLRequest reaches it. The
// probe returns that close with the address the relay dialed, and
// the relay's Observe hears it, so status can say why.
func TestRelayProbeReportsTheUnreachableClose(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	url, _ := fakeRelay(t, f.keys, func(ctx context.Context, ws *websocket.Conn, s *seen, spki []byte) bool {
		if !honestOpening(ctx, ws, s, spki) {
			return false
		}
		c := websocket.NetConn(ctx, ws, websocket.MessageBinary)
		if readSSLRequest(c) {
			_ = ws.Close(4105, "DATABASE_UNREACHABLE 203.0.113.7:5432")
		}
		return false
	}, nil)
	r := f.relay(t, relayDirect, 5432, url)
	var (
		mu       sync.Mutex
		observed []error
	)
	r.Observe = func(err error) { mu.Lock(); observed = append(observed, err); mu.Unlock() }
	_, err := relayHandshake(context.Background(), f.set, func(context.Context) *Relay { return r }, relayDirect, 5432)
	var closed *RelayClosedError
	require.ErrorAs(t, err, &closed)
	require.Equal(t, "DATABASE_UNREACHABLE", closed.Name())
	require.Equal(t, "203.0.113.7:5432", closed.Address())
	require.Eventually(t, func() bool {
		mu.Lock()
		defer mu.Unlock()
		return len(observed) == 2
	}, 5*time.Second, 10*time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	require.NoError(t, observed[0], "READY")
	require.ErrorAs(t, observed[1], &closed, "the close after READY")
	require.Equal(t, "203.0.113.7:5432", closed.Address())
}

// loginDatabase plays a database behind the relay that counts the startup
// messages it gets and answers each with answer after delay.
type loginDatabase struct {
	cert   tls.Certificate
	answer []byte
	delay  time.Duration

	mu       sync.Mutex
	logins   int
	inflight int
	// overlap counts startup messages that came while another login was
	// still waiting for its answer.
	overlap int
}

func (d *loginDatabase) serve(c net.Conn, _ *seen) {
	defer func() { _ = c.Close() }()
	if !readSSLRequest(c) {
		return
	}
	if _, err := c.Write([]byte{'S'}); err != nil {
		return
	}
	tc := tls.Server(c, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{d.cert}})
	if tc.Handshake() != nil {
		return
	}
	var n [4]byte
	if _, err := io.ReadFull(tc, n[:]); err != nil {
		return
	}
	if _, err := io.CopyN(io.Discard, tc, int64(binary.BigEndian.Uint32(n[:]))-4); err != nil {
		return
	}
	d.mu.Lock()
	d.logins++
	if d.inflight > 0 {
		d.overlap++
	}
	d.inflight++
	d.mu.Unlock()
	time.Sleep(d.delay)
	_, err := tc.Write(d.answer)
	d.mu.Lock()
	d.inflight--
	d.mu.Unlock()
	if err != nil {
		return
	}
	_, _ = io.Copy(io.Discard, tc)
}

func (d *loginDatabase) counts() (logins, overlap int) {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.logins, d.overlap
}

// okAnswer is AuthenticationOk and ReadyForQuery.
func okAnswer() []byte { return append(authRequest(0, nil), 'Z', 0, 0, 0, 5, 'I') }

// gatedPool is a pool of three connections for dsn through r.
func (f relayFixture) gatedPool(t *testing.T, dsn string, r *Relay) *pgxpool.Pool {
	t.Helper()
	cfg, err := poolConfig(dsn, func() *trustprofile.Set { return f.set }, func(context.Context) *Relay { return r })
	require.NoError(t, err)
	cfg.MaxConns = 3
	cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	return pool
}

// acquireThree opens three connections of pool at once and returns their
// errors.
func acquireThree(pool *pgxpool.Pool) []error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	errs := make([]error, 3)
	var wg sync.WaitGroup
	for i := range errs {
		wg.Go(func() {
			c, err := pool.Acquire(ctx)
			errs[i] = err
			if err == nil {
				// Held until all three are open, so each is its own
				// connection.
				time.Sleep(200 * time.Millisecond)
				c.Release()
			}
		})
	}
	wg.Wait()
	return errs
}

// Three connections and a wrong password: exactly one login reaches the
// database (CONTRACT.md, Database relay, Tests the relay path must pass). The others, and every later one with that
// password, fail with the same 28P01 without dialing the relay. A new
// password logs in again.
func TestRelayWrongPasswordLogsInOnce(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	db := &loginDatabase{cert: f.ca.leaf(t, relayPooler), answer: pgError("28P01", "password authentication failed"), delay: 300 * time.Millisecond}
	relayURL, s := fakeRelay(t, f.keys, honestOpening, db.serve)
	r := f.relay(t, relayPooler, 6543, relayURL)
	r.Logins = NewLoginGate(nil)
	pool := f.gatedPool(t, relayDSN(relayPooler, 6543, "sslmode=verify-full"), r)

	for i, err := range acquireThree(pool) {
		var pgErr *pgconn.PgError
		require.ErrorAs(t, err, &pgErr, i)
		require.Equal(t, "28P01", pgErr.Code, i)
	}
	logins, _ := db.counts()
	require.Equal(t, 1, logins, "one login reached the database")
	require.Equal(t, 1, s.get().sockets, "the others never dialed the relay")

	err := pool.Ping(context.Background())
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "28P01", pgErr.Code)
	require.Equal(t, 1, s.get().sockets, "a later connection with the refused password dials nothing")

	_, err = connectEngine(context.Background(), relayDSN(relayPooler, 6543, "sslmode=verify-full"), f.set, func(context.Context) *Relay { return r }, true)
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "28P01", pgErr.Code)
	require.Equal(t, 1, s.get().sockets, "a single connection with the refused password dials nothing either")

	// The engine's own pool: the store sets the password after the trust
	// hook, and a new password comes with a Reset of the same pool.
	var password atomic.Value
	password.Store("secret")
	cfg, err := poolConfig(relayDSN(relayPooler, 6543, "sslmode=verify-full"), func() *trustprofile.Set { return f.set }, func(context.Context) *Relay { return r })
	require.NoError(t, err)
	cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	trust := cfg.BeforeConnect
	cfg.BeforeConnect = func(ctx context.Context, cc *pgx.ConnConfig) error {
		if err := trust(ctx, cc); err != nil {
			return err
		}
		cc.Password = password.Load().(string)
		return nil
	}
	engine, err := pgxpool.NewWithConfig(context.Background(), cfg)
	require.NoError(t, err)
	defer engine.Close()
	require.Error(t, engine.Ping(context.Background()))
	require.Equal(t, 1, s.get().sockets, "the refused password, set after the trust hook, is still refused")
	password.Store("another")
	engine.Reset()
	require.Error(t, engine.Ping(context.Background()))
	logins, _ = db.counts()
	require.Equal(t, 2, logins, "the new password is tried, once")
}

// Every login through the relay is alone, the first and every later one:
// a connection logs in only after the database answered the one before,
// so a password changed under a running pool is never sent twice at once.
func TestRelayLoginsAreOneAtATime(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	db := &loginDatabase{cert: f.ca.leaf(t, relayPooler), answer: okAnswer(), delay: 200 * time.Millisecond}
	url, _ := fakeRelay(t, f.keys, honestOpening, db.serve)
	r := f.relay(t, relayPooler, 6543, url)
	r.Logins = NewLoginGate(nil)
	pool := f.gatedPool(t, relayDSN(relayPooler, 6543, "sslmode=verify-full"), r)
	for _, err := range acquireThree(pool) {
		require.NoError(t, err)
	}
	pool.Reset()
	for _, err := range acquireThree(pool) {
		require.NoError(t, err)
	}
	logins, overlap := db.counts()
	require.Equal(t, 6, logins)
	require.Zero(t, overlap, "no login reached the database while another waited for its answer")
}

// With channel_binding=require on a direct host, pgx's SCRAM-SHA-256-PLUS
// needs the connection to be its own TLS connection: the gate reads the
// login's answer without wrapping it, so a gated login gets as far as
// sending its SCRAM message.
func TestRelayGateKeepsChannelBinding(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	db, done := signaling(tlsDatabaseAsking(f.ca.leaf(t, relayDirect), authRequest(10, []byte("SCRAM-SHA-256-PLUS\x00SCRAM-SHA-256\x00\x00"))))
	url, s := fakeRelay(t, f.keys, honestOpening, db)
	r := f.relay(t, relayDirect, 5432, url)
	r.Logins = NewLoginGate(nil)
	pool := f.gatedPool(t, relayDSN(relayDirect, 5432, "sslmode=verify-full"), r)
	err := pool.Ping(context.Background())
	require.Error(t, err, "the fake database ends the exchange")
	require.NotContains(t, err.Error(), "channel binding")
	waitFor(t, done)
	require.True(t, s.get().password, "the SCRAM-SHA-256-PLUS message was sent")
}

// memLogins is a LoginStore in memory.
type memLogins struct {
	mu   sync.Mutex
	keys []string
}

func (m *memLogins) Load() ([]string, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return append([]string(nil), m.keys...), nil
}

func (m *memLogins) Save(keys []string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.keys = append([]string(nil), keys...)
	return nil
}

// Sum is a keyed hash with a fixed test key.
func (m *memLogins) Sum(b []byte) (string, error) {
	h := hmac.New(sha256.New, []byte("test key"))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil)), nil
}

// A refused credential is kept in the agent's store, as the store's keyed
// hash and never the password, so a gate made after a restart refuses it
// without dialing; the oldest goes past maxRefused, a pooler's unknown-user
// answer stays in memory only, and a login that succeeds clears them all
// (the credential changed).
func TestRelayRefusedCredentialSurvivesARestart(t *testing.T) {
	t.Parallel()
	store := &memLogins{}
	g := NewLoginGate(store)
	key := g.key("agent", "secret")
	want, _ := store.Sum([]byte("basalt-relay-login\x00agent\x00secret"))
	require.Equal(t, want, key, "the store's keyed hash")
	g.record(key, loginRejected)
	require.Equal(t, []string{key}, store.keys)
	require.True(t, NewLoginGate(store).isRefused(key), "after a restart")

	tenant := g.key("agent", "pooler")
	g.record(tenant, loginRejectedForNow)
	require.True(t, g.isRefused(tenant))
	require.Equal(t, []string{key}, store.keys, "a pooler's unknown-user answer is not kept")
	require.False(t, NewLoginGate(store).isRefused(tenant))

	for i := range maxRefused {
		g.record(g.key("agent", strconv.Itoa(i)), loginRejected)
	}
	require.Len(t, store.keys, maxRefused)
	require.False(t, NewLoginGate(store).isRefused(key), "the oldest went first")
	g.record(g.key("agent", "right"), loginOK)
	require.Empty(t, store.keys)
	require.False(t, NewLoginGate(store).isRefused(g.key("agent", "0")))
	require.True(t, strings.HasPrefix(NewLoginGate(nil).key("agent", "secret"), "mem:"), "no store: a hash in memory only")
}

// pgx's CancelRequest dials through the same config as the connection's
// login. That dial is not a login: it never waits for a turn, even one
// another login holds, and never records.
func TestRelayCancelDialTakesNoTurn(t *testing.T) {
	t.Parallel()
	g := NewLoginGate(nil)
	cfg, err := pgconn.ParseConfig(relayDSN("db.example.com", 5432, ""))
	require.NoError(t, err)
	dials := 0
	cfg.DialFunc = func(context.Context, string, string) (net.Conn, error) {
		dials++
		c, _ := net.Pipe()
		return c, nil
	}
	g.install(cfg, true)
	c, err := cfg.DialFunc(context.Background(), "tcp", "db.example.com:5432")
	require.NoError(t, err)
	require.NoError(t, c.Close(), "the login ends; its turn is given back")
	g.slot <- struct{}{} // another login holds the turn
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	c, err = cfg.DialFunc(ctx, "tcp", "db.example.com:5432")
	require.NoError(t, err, "the cancel dial does not wait for the turn")
	_ = c.Close()
	require.Equal(t, 2, dials)
	<-g.slot
}

// The engine's single connections take their turn at the gate too: one
// refused through ConnectEngine is refused for the pool without dialing,
// while a .pending credential's refusal (ConnectPending) is not recorded.
func TestRelaySingleConnectionsShareTheGate(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	db := &loginDatabase{cert: f.ca.leaf(t, relayPooler), answer: pgError("28P01", "password authentication failed")}
	url, s := fakeRelay(t, f.keys, honestOpening, db.serve)
	r := f.relay(t, relayPooler, 6543, url)
	r.Logins = NewLoginGate(nil)
	src := func(context.Context) *Relay { return r }
	dsn := relayDSN(relayPooler, 6543, "sslmode=verify-full")

	_, err := connectEngine(context.Background(), dsn, f.set, src, false)
	require.Error(t, err)
	_, err = connectEngine(context.Background(), dsn, f.set, src, false)
	require.Error(t, err)
	require.Equal(t, 2, s.get().sockets, "a .pending refusal is not recorded")

	_, err = connectEngine(context.Background(), dsn, f.set, src, true)
	require.Error(t, err)
	require.Equal(t, 3, s.get().sockets)
	require.Error(t, f.gatedPool(t, dsn, r).Ping(context.Background()))
	_, err = connectEngine(context.Background(), dsn, f.set, src, false)
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "28P01", pgErr.Code)
	require.Equal(t, 3, s.get().sockets, "recorded: neither the pool nor a single connection dials again")
}

// The login's answer is read from the bytes after TLS: AuthenticationOk
// proves the credential, class 28 or a pooler not knowing the user refuses
// it, and a SASL step, a parameter or
// another error says nothing yet or nothing about the password.
func TestLoginAnswer(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		in     []byte
		answer int
	}{
		"ok":                 {authRequest(0, nil), loginOK},
		"sasl step":          {authRequest(10, []byte("SCRAM-SHA-256\x00\x00")), -1},
		"wrong password":     {pgError("28P01", "password authentication failed"), loginRejected},
		"no such role":       {pgError("28000", "role does not exist"), loginRejected},
		"pooler tenant":      {pgError("XX000", "Tenant or user not found"), loginRejectedForNow},
		"other internal":     {pgError("XX000", "something broke"), loginUnknown},
		"parameter":          {append([]byte{'S', 0, 0, 0, 8}, "a\x00b\x00"...), -1},
		"bad length":         {[]byte{'R', 0, 0, 0, 1}, loginUnknown},
		"error without code": {append([]byte{'E', 0, 0, 0, 5}, 0), loginUnknown},
	} {
		answer, used, more := loginAnswer(tc.in)
		require.False(t, more, name)
		require.Equal(t, tc.answer, answer, name)
		require.Positive(t, used, name)
	}
	_, _, more := loginAnswer(pgError("28P01", "x")[:7])
	require.True(t, more, "a message split across reads waits for the rest")

	// Split across reads, after a SASL step.
	gate := NewLoginGate(nil)
	a := &loginAttempt{gate: gate, key: gate.key("u", "p"), record: true}
	w := &loginWatch{a: a}
	stream := append(authRequest(10, []byte("SCRAM-SHA-256\x00\x00")), pgError("28P01", "password authentication failed")...)
	for i := range stream {
		w.see(stream[i : i+1])
	}
	rejected := a.gate.isRefused(gate.key("u", "p"))
	require.True(t, rejected)
}

// failOnceLogins is a store whose hash fails on the first call and works
// after.
type failOnceLogins struct {
	memLogins
	failed bool
}

func (s *failOnceLogins) Sum(b []byte) (string, error) {
	if !s.failed {
		s.failed = true
		return "", errors.New("no key")
	}
	return s.memLogins.Sum(b)
}

// Once a store could not hash, the gate keeps its in-memory hash for the
// run: a refusal recorded under it still matches when the store works again.
func TestLoginGateKeepsMemoryHashForTheRun(t *testing.T) {
	t.Parallel()
	g := NewLoginGate(&failOnceLogins{})
	first := g.key("agent", "secret")
	require.True(t, strings.HasPrefix(first, "mem:"))
	g.record(first, loginRejected)
	require.Equal(t, first, g.key("agent", "secret"), "the store works now; the hash does not change")
	require.True(t, g.isRefused(g.key("agent", "secret")))
}
