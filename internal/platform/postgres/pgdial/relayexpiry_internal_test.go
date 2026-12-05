package pgdial

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant/relaygranttest"
)

// relayExpiring is f's relay to the direct host with a grant whose exp is
// exp.
func (f relayFixture) relayExpiring(t *testing.T, url string, exp time.Time) *Relay {
	t.Helper()
	c := relaygranttest.For(f.keys.EngineID(), relayDirect, 5432)
	c.Exp = exp.Unix()
	c.Iat = c.Exp - int64((10 * time.Minute).Seconds())
	r, err := (&Relay{Token: relaygranttest.Token(t, c), Signer: f.keys, url: url}).parsed()
	require.NoError(t, err)
	return r
}

// The relay closes every connection at its grant's exp with GRANT_EXPIRED.
// That close is routine: status is not told, so it does not show the relay
// as unreachable while the engine holds a renewed grant. The same close
// long before the grant's exp (a revoke) is told.
func TestRelayCloseAtTheGrantsExpiryIsNotObserved(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	expire := func(ctx context.Context, ws *websocket.Conn, s *seen, spki []byte) bool {
		if !honestOpening(ctx, ws, s, spki) {
			return false
		}
		_ = ws.Close(4100, "GRANT_EXPIRED")
		return false
	}
	url, _ := fakeRelay(t, f.keys, expire, nil)
	for name, tc := range map[string]struct {
		exp      time.Time
		local    time.Time
		observed bool
	}{
		"at the grant's exp":          {exp: time.Now().Add(-time.Second)},
		"within the clock skew":       {exp: time.Now().Add(30 * time.Second)},
		"long before the grant's exp": {exp: time.Now().Add(8 * time.Minute), observed: true},
		// The engine's own expiry (receipt time plus life) decides, not the
		// signed exp read against this machine's clock.
		"at the expiry by the engine's clock": {exp: time.Now().Add(8 * time.Minute), local: time.Now()},
		"long before the engine's expiry":     {exp: time.Now(), local: time.Now().Add(8 * time.Minute), observed: true},
	} {
		t.Run(name, func(t *testing.T) {
			r := f.relayExpiring(t, url, tc.exp)
			r.Expires = tc.local
			var mu sync.Mutex
			var closes []error
			r.Observe = func(err error) {
				if err != nil {
					mu.Lock()
					closes = append(closes, err)
					mu.Unlock()
				}
			}
			conn, err := r.dial(context.Background(), "tcp", "")
			require.NoError(t, err)
			defer func() { _ = conn.Close() }()
			_, err = io.ReadAll(conn)
			var closed *RelayClosedError
			require.ErrorAs(t, err, &closed)
			require.True(t, closed.GrantExpired())
			mu.Lock()
			defer mu.Unlock()
			if tc.observed {
				require.Len(t, closes, 1)
				require.True(t, errors.As(closes[0], &closed) && closed.GrantExpired())
			} else {
				require.Empty(t, closes, "the close at the grant's expiry is routine")
			}
		})
	}
}

// The pool retires a relay connection a minute before the exp of the grant
// it opened with, whatever wraps it (TLS, the reserved slot, the login
// gate), so a new one opens with the renewed grant before the relay closes
// the old one. A connection opened less than a minute ago is kept to the
// end, so a grant that could not be renewed never makes the pool dial in a
// loop. A direct connection is never retired this way.
func TestPoolRetiresARelayConnectionBeforeItsGrantsExpiry(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	exp := now.Add(10 * time.Minute)
	rc := &relayConn{opened: now, expires: exp}
	for name, conn := range map[string]net.Conn{
		"bare":             rc,
		"tls":              tls.Client(rc, &tls.Config{}),
		"tls over a slot":  tls.Client(&slotConn{Conn: rc}, &tls.Config{}),
		"tls over a gate":  tls.Client(&gateConn{Conn: rc}, &tls.Config{}),
		"slot over a gate": &slotConn{Conn: &gateConn{Conn: rc}},
	} {
		require.False(t, retiring(conn, exp.Add(-RelayRetireBeforeExpiry-time.Second)), name)
		require.True(t, retiring(conn, exp.Add(-RelayRetireBeforeExpiry)), name)
		require.True(t, retiring(conn, exp.Add(time.Minute)), name)
	}

	fresh := &relayConn{opened: exp.Add(-30 * time.Second), expires: exp}
	require.False(t, retiring(fresh, exp.Add(-10*time.Second)), "opened less than a minute ago: kept")
	require.True(t, retiring(fresh, exp.Add(30*time.Second)), "kept until a minute after it opened")

	direct, other := net.Pipe()
	defer func() { _ = direct.Close(); _ = other.Close() }()
	require.False(t, retiring(direct, exp.Add(time.Hour)), "a direct connection")
	require.Equal(t, time.Minute, RelayRetireBeforeExpiry)
}

// The relay closes a live connection at its grant's exp with GRANT_EXPIRED.
// The statement it cut fails as a lost connection: pgx reports a
// connection that died under a statement as pgconn.ErrConnClosed, which the
// store reads as lost (a read runs once more, a write returns the error);
// where the relay's close itself surfaces, GRANT_EXPIRED is lost too. The
// next connection opens a new socket with the grant the source holds then.
func TestAGrantExpiredCloseOfALiveConnectionReachesTheStatement(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	sockets := make(chan *websocket.Conn, 2)
	open := func(ctx context.Context, ws *websocket.Conn, s *seen, spki []byte) bool {
		if !honestOpening(ctx, ws, s, spki) {
			return false
		}
		sockets <- ws
		return true
	}
	ready := append(authRequest(0, nil), 'Z', 0, 0, 0, 5, 'I')
	cert := f.ca.leaf(t, relayPooler)
	db := func(c net.Conn, s *seen) {
		ws := <-sockets
		if !readSSLRequest(c) {
			return
		}
		if _, err := c.Write([]byte{'S'}); err != nil {
			return
		}
		tc := tls.Server(c, &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{cert}})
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
		if _, err := tc.Write(ready); err != nil {
			return
		}
		// The engine's statement arrives; the grant runs out under it.
		var typ [1]byte
		if _, err := io.ReadFull(tc, typ[:]); err != nil {
			return
		}
		_ = ws.Close(4100, "GRANT_EXPIRED")
	}
	url, s := fakeRelay(t, f.keys, open, db)
	var sourced atomic.Int32
	source := func(context.Context) *Relay {
		sourced.Add(1)
		return f.relay(t, relayPooler, 6543, url)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	dsn := relayDSN(relayPooler, 6543, "sslmode=verify-full")

	conn, err := connectEngine(ctx, dsn, f.set, source, true)
	require.NoError(t, err)
	_, err = conn.Exec(ctx, "select 1")
	require.Error(t, err)
	var closed *RelayClosedError
	if errors.As(err, &closed) {
		require.True(t, closed.GrantExpired())
	} else {
		require.ErrorIs(t, err, pgconn.ErrConnClosed, "a lost connection, as the store reads it")
	}
	_ = conn.Close(ctx)
	before, sourcedBefore := s.get().sockets, sourced.Load()

	next, err := connectEngine(ctx, dsn, f.set, source, true)
	require.NoError(t, err)
	defer func() { _ = next.Close(ctx) }()
	require.Greater(t, s.get().sockets, before, "the next connection opens a new socket")
	require.Greater(t, sourced.Load(), sourcedBefore, "with the grant the source holds then")
}

// The pool's retirement compares wall times: a connection opened before
// the computer slept 20 minutes, on a 10-minute grant, is retiring on
// waking. With the monotonic reading time.Now carries, which stops during
// a pause, it would not be.
func TestRelayRetirementCountsAPause(t *testing.T) {
	t.Parallel()
	opened := wallNow()
	require.NotContains(t, opened.String(), "m=", "the relay's clock is wall time only")
	rc := &relayConn{opened: opened, expires: opened.Add(10 * time.Minute)}
	require.False(t, retiring(rc, wallNow()), "fresh")
	require.True(t, retiring(rc, opened.Add(20*time.Minute)), "after the pause")
}
