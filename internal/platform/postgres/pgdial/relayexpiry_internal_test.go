package pgdial

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/coder/websocket"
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
		observed bool
	}{
		"at the grant's exp":          {time.Now().Add(-time.Second), false},
		"within the clock skew":       {time.Now().Add(30 * time.Second), false},
		"long before the grant's exp": {time.Now().Add(8 * time.Minute), true},
	} {
		t.Run(name, func(t *testing.T) {
			r := f.relayExpiring(t, url, tc.exp)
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
