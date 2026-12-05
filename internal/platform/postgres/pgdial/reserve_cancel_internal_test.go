package pgdial

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A single connection holds the agent's reserved slot. When it breaks, pgx
// dials through its config again to send a CancelRequest: that dial fails
// at once instead of waiting for the slot the dying connection holds, and
// the next single connection dials once the broken one is closed.
func TestEngineCancelDialDoesNotWaitForTheReserve(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	url, _ := fakeRelay(t, f.keys, honestOpening, tlsDatabase(f.ca.leaf(t, relayPooler)))
	r := f.relay(t, relayPooler, 6543, url)
	r.Reserve = NewReserve()
	src := func(context.Context) *Relay { return r }
	dsn := relayDSN(relayPooler, 6543, "sslmode=verify-full")
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	cfg, err := engineConfig(ctx, dsn, f.set, src, true)
	require.NoError(t, err)
	c, err := cfg.DialFunc(ctx, "tcp", "db:6543")
	require.NoError(t, err)

	cancelCtx, cancelDone := context.WithTimeout(context.Background(), time.Second)
	defer cancelDone()
	_, err = cfg.DialFunc(cancelCtx, "tcp", "db:6543")
	require.ErrorIs(t, err, errRelaySecondDial, "the cancel dial fails at once")

	require.NoError(t, c.Close())
	next, err := engineConfig(ctx, dsn, f.set, src, true)
	require.NoError(t, err)
	c, err = next.DialFunc(ctx, "tcp", "db:6543")
	require.NoError(t, err, "the closed connection gave the slot back")
	require.NoError(t, c.Close())
}
