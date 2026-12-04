package pgdial

import (
	"context"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/pkg/trustprofile"
)

// A connection dials the relay once, for its login. pgx dials again
// through the same config when it closes a connection that broke, to send a
// CancelRequest; that config holds the grant the connection opened with,
// which a renewal has since replaced and which may have run out. The second
// dial opens no socket, so the relay never sees the old grant, and nothing
// is told to Observe.
func TestARelayConnectionDialsOnceAndNeverWithItsOldGrant(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	url, s := fakeRelay(t, f.keys, honestOpening, nil)
	r := f.relay(t, relayDirect, 5432, url)
	observed := 0
	r.Observe = func(error) { observed++ }
	cfg, err := pgconn.ParseConfig(relayDSN(relayDirect, 5432, "sslmode=verify-full"))
	require.NoError(t, err)
	got, err := route(context.Background(), cfg, f.set, func(context.Context) *Relay { return r })
	require.NoError(t, err)
	require.NotNil(t, got)

	c, err := cfg.DialFunc(context.Background(), "tcp", "db:5432")
	require.NoError(t, err)
	defer func() { _ = c.Close() }()
	_, err = cfg.DialFunc(context.Background(), "tcp", "db:5432")
	require.ErrorIs(t, err, errRelaySecondDial)
	require.Equal(t, 1, s.get().sockets, "no socket for the cancel request")
	require.Equal(t, []string{r.Token}, s.get().grants)
	require.Equal(t, 1, observed, "the refused second dial is not a dial through the relay")
}

// After a renewal, every dial through the relay presents the renewed
// grant: a pool connection, the engine's single connections (a login, a
// .pending credential's) and the reach probe, each asking the source for
// the relay as it dials.
func TestEveryRelayDialPresentsTheRenewedGrant(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	url, s := fakeRelay(t, f.keys, honestOpening, nil)
	first := f.relay(t, relayDirect, 5432, url)
	renewed := f.relay(t, relayDirect, 5432, url)
	require.NotEqual(t, first.Token, renewed.Token)
	current := first
	source := func(context.Context) *Relay { return current }
	dsn := relayDSN(relayDirect, 5432, "sslmode=verify-full&connect_timeout=5")
	trust := func() *trustprofile.Set { return f.set }
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()

	cfg, err := poolConfig(dsn, trust, source)
	require.NoError(t, err)
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	require.NoError(t, err)
	defer pool.Close()

	dials := []struct {
		name string
		dial func()
	}{
		{"pool", func() { _ = pool.Ping(ctx) }},
		{"engine connection", func() { _, _ = connectEngine(ctx, dsn, f.set, source, true) }},
		{"pending credential", func() { _, _ = connectEngine(ctx, dsn, f.set, source, false) }},
		{"reach probe", func() { _, _ = relayHandshake(ctx, f.set, source, relayDirect, 5432) }},
	}
	// One dial on each path before the renewal.
	for _, d := range dials {
		d.dial()
	}
	before := len(s.get().grants)
	require.GreaterOrEqual(t, before, len(dials))
	for _, tok := range s.get().grants {
		require.Equal(t, first.Token, tok)
	}

	// And one on each after it: the renewed grant, never the first.
	current = renewed
	for _, d := range dials {
		d.dial()
		grants := s.get().grants
		require.Greater(t, len(grants), before, d.name)
		require.Equal(t, renewed.Token, grants[len(grants)-1], d.name)
		before = len(grants)
	}
}

// The sweep ends with its context, which the engine cancels when it closes
// the agent's pool, so a rebuilt agent leaves no sweep behind.
func TestSweepEndsWhenItsContextIsCancelled(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	url, _ := fakeRelay(t, f.keys, honestOpening, nil)
	pool := f.gatedPool(t, relayDSN(relayPooler, 6543, "sslmode=verify-full"), f.relay(t, relayPooler, 6543, url))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { RetireRelayIdle(ctx, pool); close(done) }()
	select {
	case <-done:
		t.Fatal("the sweep ended before its context")
	case <-time.After(50 * time.Millisecond):
	}
	cancel()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the sweep outlived its context")
	}
}

// A connection that sat idle on the relay path is retired by the sweep: the
// pool looks at a connection only when it hands it out or takes it back,
// so without the sweep one idle through the last minute before its grant's
// exp is closed by the relay at the exp. The sweep keeps a connection that
// carried bytes lately and drops one idle for RelayConnIdleTime, by the
// bytes on its socket (giving a connection back resets the pool's own idle
// clock).
func TestSweepRetiresAnIdleRelayConnection(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	ready := append(authRequest(0, nil), 'Z', 0, 0, 0, 5, 'I')
	url, _ := fakeRelay(t, f.keys, honestOpening, tlsDatabaseAsking(f.ca.leaf(t, relayPooler), ready))
	r := f.relay(t, relayPooler, 6543, url)
	pool := f.gatedPool(t, relayDSN(relayPooler, 6543, "sslmode=verify-full"), r)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	c, err := pool.Acquire(ctx)
	require.NoError(t, err)
	c.Release()
	require.EqualValues(t, 1, pool.Stat().TotalConns())

	sweepRelayIdle(ctx, pool, time.Now().Add(RelayConnIdleTime-time.Minute))
	require.EqualValues(t, 1, pool.Stat().TotalConns(), "active lately: kept")
	sweepRelayIdle(ctx, pool, time.Now().Add(RelayConnIdleTime+time.Minute))
	require.Eventually(t, func() bool { return pool.Stat().TotalConns() == 0 }, 5*time.Second, 10*time.Millisecond, "idle: retired")
}
