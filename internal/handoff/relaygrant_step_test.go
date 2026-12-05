package handoff

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// ctxRenewer answers each renewal with renew(ctx), and counts them.
type ctxRenewer struct {
	mu    sync.Mutex
	calls int
	renew func(ctx context.Context) (string, error)
}

func (r *ctxRenewer) Renew(ctx context.Context, _ string) (string, error) {
	r.mu.Lock()
	r.calls++
	r.mu.Unlock()
	return r.renew(ctx)
}

func (r *ctxRenewer) count() int { r.mu.Lock(); defer r.mu.Unlock(); return r.calls }

// A renewal that ends because its caller gave up (a dial cancelled) is not
// a failure of the connect service: no backoff, the next look asks again.
// A renewal the service did not answer in time still backs off.
func TestGrantRenewalCancelledByItsCallerDoesNotBackOff(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	f := newGrantsFixture(t, grantToken(t, issued), nil)
	next := grantToken(t, issued.Add(12*time.Hour))
	ctx, cancel := context.WithCancel(context.Background())
	r := &ctxRenewer{renew: func(ctx context.Context) (string, error) {
		cancel()
		<-ctx.Done()
		return "", ctx.Err()
	}}
	f.g.renewer = r
	f.clock.add(12 * time.Hour)
	f.g.Step(ctx)
	require.Equal(t, 1, r.count())

	r.renew = func(context.Context) (string, error) { return next, nil }
	f.g.Step(context.Background())
	require.Equal(t, 2, r.count(), "the cancelled renewal set no backoff")
	require.Equal(t, next, f.file.token)

	f = newGrantsFixture(t, grantToken(t, issued), nil)
	r = &ctxRenewer{renew: func(context.Context) (string, error) { return "", context.DeadlineExceeded }}
	f.g.renewer = r
	f.clock.add(12 * time.Hour)
	f.g.Step(context.Background())
	f.g.Step(context.Background())
	require.Equal(t, 1, r.count(), "a renewal that timed out with its caller still there backs off")
}

// A dial waiting for another renewal gives up when its context ends, and
// dials with the grant it has.
func TestGrantDialWaitingForARenewalEndsWithItsContext(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	old := grantToken(t, issued)
	f := newGrantsFixture(t, old, nil)
	started, release := make(chan struct{}), make(chan struct{})
	f.g.renewer = &ctxRenewer{renew: func(context.Context) (string, error) {
		close(started)
		<-release
		return "", context.DeadlineExceeded
	}}
	f.clock.add(12 * time.Hour)
	done := make(chan struct{})
	go func() { defer close(done); f.g.Step(context.Background()) }()
	<-started
	defer func() { <-done }()
	defer close(release)

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	got := make(chan string, 1)
	go func() { got <- f.g.Token(ctx) }()
	select {
	case token := <-got:
		require.Equal(t, old, token)
	case <-time.After(3 * time.Second):
		t.Fatal("the dial kept waiting for the other renewal after its context ended")
	}
}
