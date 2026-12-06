package handoff

import (
	"context"
	"sync"
	"time"
)

// The engine's shared polling schedule (CONTRACT.md, Connect, Connect
// limits): its CollectAddress calls for every pending setup, link and
// removal of all its agents, and LinkAccess, share one schedule per engine
// key, at most one call every ScheduleGap. Each loop asks on its own
// cadence (15 seconds) and waits its turn here, so with several setups
// waiting each is asked every ScheduleGap times their number. On
// RATE_LIMITED none of them is made, for any setup, until the service's
// retryAfterSeconds passed. ReportReach, ReportRemoved and RenewRelayGrant
// are limited apart and do not go through it.

// ScheduleGap is the least time between two of the engine's collect or link
// calls: the service counts 1 call per 10 seconds per engine key.
const ScheduleGap = 10 * time.Second

// Schedule is one engine key's shared schedule. The zero value is not
// usable: use NewSchedule. A nil *Schedule makes every call at once.
type Schedule struct {
	gap time.Duration
	now func() time.Time
	// turn is held by the one call waiting for its time: the others queue
	// on it in order, so the setups are taken in turn.
	turn chan struct{}
	mu   sync.Mutex
	// next is the earliest time of the next call; blocked holds every call
	// back after RATE_LIMITED.
	next, blocked time.Time
}

// NewSchedule is a schedule that spaces calls gap apart on clock now.
func NewSchedule(gap time.Duration, now func() time.Time) *Schedule {
	if now == nil {
		panic("handoff: a schedule needs a clock")
	}
	return &Schedule{gap: gap, now: now, turn: make(chan struct{}, 1)}
}

// atOnceKey marks a context whose call is the person's status: it is made
// at once, without waiting for its turn, unless RATE_LIMITED holds every
// call back.
type atOnceKey struct{}

// AtOnce marks ctx as a status call's (CONTRACT.md: the engine collects
// "at once on status").
func AtOnce(ctx context.Context) context.Context { return context.WithValue(ctx, atOnceKey{}, true) }

func atOnce(ctx context.Context) bool {
	v, ok := ctx.Value(atOnceKey{}).(bool)
	return ok && v
}

// Wait blocks until the next call may be made and takes its turn: nil, or
// a *RateLimitedError when RATE_LIMITED still holds every call back (at once
// for a status call, AtOnce; after waitChecks checks for a loop's), or ctx's
// error. A status call goes at once and
// never queues.
func (s *Schedule) Wait(ctx context.Context) error {
	if s == nil {
		return nil
	}
	if atOnce(ctx) {
		s.mu.Lock()
		defer s.mu.Unlock()
		now := s.now()
		if now.Before(s.blocked) {
			return &RateLimitedError{After: s.blocked.Sub(now)}
		}
		s.next = now.Add(s.gap)
		return nil
	}
	select {
	case s.turn <- struct{}{}:
	case <-ctx.Done():
		return ctx.Err()
	}
	defer func() { <-s.turn }()
	// The time left, checked again after each wait: a RATE_LIMITED answer
	// that came meanwhile holds this call back too. The call goes only once
	// a check finds no time left; after waitChecks checks that still find
	// some it is refused as rate limited, never let through, so a call ends
	// even on a clock that stands still.
	for check := 1; ; check++ {
		wait := s.until()
		if wait <= 0 {
			break
		}
		if check == waitChecks {
			return &RateLimitedError{After: wait}
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next = s.now().Add(s.gap)
	return nil
}

// waitChecks is how many times a loop's call looks at the time left before
// it gives up as rate limited: not a limit the contract sets, only an end
// for a wait that keeps being pushed back (or a clock that stands still);
// the loop asks again on its next turn.
const waitChecks = 3

// until is how long until the next call may be made.
func (s *Schedule) until() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	at := s.next
	if s.blocked.After(at) {
		at = s.blocked
	}
	return at.Sub(s.now())
}

// Limited records a RATE_LIMITED answer: no call is made for after.
func (s *Schedule) Limited(after time.Duration) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if until := s.now().Add(after); until.After(s.blocked) {
		s.blocked = until
	}
}
