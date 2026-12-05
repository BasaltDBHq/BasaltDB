package handoff

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The 7 days a grant still renews after its expiry are counted on this
// machine's clock, from when it received the grant plus its life, never
// from the signed exp: a grant whose exp is 8 days behind this machine's
// clock still renews.
func TestGrantRenewalWindowRunsOnTheEnginesClock(t *testing.T) {
	t.Parallel()
	f := newGrantsFixture(t, "", nil)
	r := &ctxRenewer{renew: func(context.Context) (string, error) { return "", errors.New("connect: unavailable") }}
	f.g.renewer = r
	require.NoError(t, f.g.Adopt(grantToken(t, f.clock.now().Add(-9*24*time.Hour)), grantAddr))
	f.clock.add(12 * time.Hour)
	f.g.Step(context.Background())
	require.Equal(t, 1, r.count(), "the engine's clock says the grant is due, not too old")
	p, err := f.g.Refusal()
	require.NoError(t, err)
	require.Empty(t, p)

	f.clock.add(12*time.Hour + 7*24*time.Hour + time.Minute)
	f.g.Step(context.Background())
	require.Equal(t, 1, r.count(), "past the window by the engine's clock the service is not asked")
	_, err = f.g.Refusal()
	require.ErrorIs(t, err, ErrGrantTooOld)
}
