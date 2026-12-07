package handoff

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/connecthandoff"
)

// The shared schedule (CONTRACT.md, Connect, Connect limits): calls are
// spaced at least its gap apart whichever loop makes them; RATE_LIMITED
// holds every call back; a status call goes at once unless RATE_LIMITED
// holds it back, and then makes no call.
func TestScheduleSpacesEveryCall(t *testing.T) {
	t.Parallel()
	const gap = 40 * time.Millisecond
	s := NewSchedule(gap, time.Now)
	var (
		mu  sync.Mutex
		ats []time.Time
		wg  sync.WaitGroup
	)
	for range 3 {
		wg.Go(func() {
			require.NoError(t, s.Wait(context.Background()))
			mu.Lock()
			ats = append(ats, time.Now())
			mu.Unlock()
		})
	}
	wg.Wait()
	require.Len(t, ats, 3)
	first, last := ats[0], ats[0]
	for _, at := range ats {
		first, last = minTime(first, at), maxTime(last, at)
	}
	require.GreaterOrEqual(t, last.Sub(first), 2*gap-5*time.Millisecond, "three calls take two gaps")

	require.NoError(t, s.Wait(AtOnce(context.Background())), "a status call goes at once")

	s.Limited(time.Hour)
	var rl *connecthandoff.RateLimitedError
	require.ErrorAs(t, s.Wait(AtOnce(context.Background())), &rl, "RATE_LIMITED holds a status call back too")
	ctx, cancel := context.WithTimeout(context.Background(), 2*gap)
	defer cancel()
	require.ErrorIs(t, s.Wait(ctx), context.DeadlineExceeded, "and every loop's call")

	// A clock that stands still never holds a call for good.
	still := time.Now()
	frozen := NewSchedule(gap, func() time.Time { return still })
	require.NoError(t, frozen.Wait(context.Background()))
	require.ErrorAs(t, frozen.Wait(context.Background()), &rl, "a still clock ends the wait, refused, not let through")

	var none *Schedule
	require.NoError(t, none.Wait(context.Background()), "no schedule: at once")
	none.Limited(time.Hour)
}

// A client on the schedule takes its turn for Collect and Link, and a
// RATE_LIMITED answer to either holds the other back.
// A RATE_LIMITED answer that comes while a call waits out an earlier one
// holds it back too, however many come: the call is never let through
// while one holds.
func TestScheduleHoldsEveryLaterRateLimited(t *testing.T) {
	t.Parallel()
	const step = 100 * time.Millisecond
	s := NewSchedule(time.Millisecond, time.Now)
	s.Limited(step)
	done := make(chan error, 1)
	go func() { done <- s.Wait(context.Background()) }()
	time.Sleep(step / 2)
	s.Limited(2 * step) // during the first wait: ends at 2.5 steps
	time.Sleep(step)
	s.Limited(time.Hour) // during the second wait
	select {
	case err := <-done:
		var rl *RateLimitedError
		require.ErrorAs(t, err, &rl, "the third RATE_LIMITED holds the call back too")
		require.Greater(t, rl.After, 50*time.Minute)
	case <-time.After(10 * time.Second):
		t.Fatal("the wait did not end")
	}
	var rl *RateLimitedError
	require.ErrorAs(t, s.Wait(AtOnce(context.Background())), &rl, "and a status call")
}

func TestPacedClientSharesRateLimited(t *testing.T) {
	t.Parallel()
	svc := &linkService{err: &RateLimitedError{After: time.Hour}}
	s := NewSchedule(time.Millisecond, time.Now)
	c := NewClient(svc, &recordingSigner{}, time.Now).Paced(s)
	var rl *RateLimitedError
	_, err := c.Link(context.Background(), fixtureID, fixtureFingerprint, db)
	require.ErrorAs(t, err, &rl)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	_, err = c.Collect(ctx, fixtureID, fixtureFingerprint)
	require.ErrorIs(t, err, context.DeadlineExceeded, "no collect while RATE_LIMITED holds")
	require.Len(t, svc.got, 1)
}

func minTime(a, b time.Time) time.Time {
	if b.Before(a) {
		return b
	}
	return a
}

func maxTime(a, b time.Time) time.Time {
	if b.After(a) {
		return b
	}
	return a
}
