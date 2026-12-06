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
	mu  sync.Mutex
	// next is the earliest time of the next call; blocked holds every call
	// back after RATE_LIMITED.
	next, blocked time.Time
}

// NewSchedule is a schedule that spaces calls gap apart on clock now.
func NewSchedule(gap time.Duration, now func() time.Time) *Schedule {
	if now == nil {
		panic("handoff: a schedule needs a clock")
	}
	return &Schedule{gap: gap, now: now}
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
// a *RateLimitedError when ctx is a status call's (AtOnce) and RATE_LIMITED
// holds every call back, or ctx's error.
func (s *Schedule) Wait(ctx context.Context) error {
	if s == nil {
		return nil
	}
	for {
		s.mu.Lock()
		now := s.now()
		at := s.next
		if s.blocked.After(at) {
			at = s.blocked
		}
		if atOnce(ctx) {
			if now.Before(s.blocked) {
				s.mu.Unlock()
				return &RateLimitedError{After: s.blocked.Sub(now)}
			}
			at = now
		}
		if !now.Before(at) {
			s.next = now.Add(s.gap)
			s.mu.Unlock()
			return nil
		}
		s.mu.Unlock()
		t := time.NewTimer(at.Sub(now))
		select {
		case <-ctx.Done():
			t.Stop()
			return ctx.Err()
		case <-t.C:
		}
	}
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
