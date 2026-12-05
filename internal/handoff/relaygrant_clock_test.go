package handoff

import (
	"bytes"
	"context"
	"log/slog"
	"math/rand/v2"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant/relaygranttest"
)

// tenMinuteGrant is a grant for agent issued at issued, living 10 minutes
// as the connect service signs it.
func tenMinuteGrant(t *testing.T, agent string, issued time.Time) string {
	t.Helper()
	c := relaygranttest.For(grantEngine, grantHost, grantPort)
	c.Iat, c.Exp, c.Agent = issued.Unix(), issued.Add(10*time.Minute).Unix(), agent
	return relaygranttest.Token(t, c)
}

// rateLimitedConnect renews one grant per 10 seconds per engine key, as
// the connect service does, and answers RATE_LIMITED with the wait until
// the next slot otherwise.
type rateLimitedConnect struct {
	t       *testing.T
	mu      sync.Mutex
	clock   func() time.Time
	next    time.Time
	renewed map[string]time.Time
}

func (c *rateLimitedConnect) Renew(_ context.Context, token string) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.clock()
	if now.Before(c.next) {
		return "", &RateLimitedError{After: c.next.Sub(now)}
	}
	c.next = now.Add(10 * time.Second)
	old, err := relaygrant.Parse(token)
	require.NoError(c.t, err)
	c.renewed[old.Agent] = now
	return tenMinuteGrant(c.t, old.Agent, now), nil
}

// An engine's agents share one renewal rate at the connect service. Five
// agents waking at once with expired grants are told RATE_LIMITED, come
// back after the wait the service names plus up to 10 random seconds (not
// a failure: no growing backoff), and all renew within about a minute.
func TestAgentsWakingTogetherAllRenewWithinAMinute(t *testing.T) {
	t.Parallel()
	clock := newFakeClock(time.Unix(1_800_000_000, 0))
	connect := &rateLimitedConnect{t: t, clock: clock.now, renewed: map[string]time.Time{}}
	start := clock.now()
	agents := []string{"bot_a", "bot_b", "bot_c", "bot_d", "bot_e"}
	grants := make([]*RelayGrants, len(agents))
	for i, agent := range agents {
		src := rand.New(rand.NewPCG(1, uint64(i)))
		grants[i] = NewRelayGrants(RelayGrantOptions{
			File: &memGrantFile{token: tenMinuteGrant(t, agent, start.Add(-20*time.Minute))}, Renewer: connect,
			EngineID: grantEngine, Agent: agent, Now: clock.now, Log: slog.New(slog.NewTextHandler(&bytes.Buffer{}, nil)),
			Jitter: src.Float64,
		})
	}
	ctx := context.Background()
	for clock.now().Sub(start) <= 2*time.Minute {
		for _, g := range grants {
			g.Step(ctx)
		}
		clock.add(time.Second)
	}
	for i, agent := range agents {
		at, ok := connect.renewed[agent]
		require.True(t, ok, "%s never renewed", agent)
		require.LessOrEqual(t, at.Sub(start), 70*time.Second, "%s renewed late", agent)
		require.Zero(t, grants[i].failures, "RATE_LIMITED is not a failure")
	}
}

// The engine never compares the connect service's iat or exp with its own
// clock: with that clock 6 minutes behind or ahead, a grant renews 5
// minutes after it was received and runs out 10 minutes after, by the
// engine's own clock.
func TestTheGrantsTimesRunOnTheEnginesClock(t *testing.T) {
	t.Parallel()
	for name, off := range map[string]time.Duration{"behind": -6 * time.Minute, "ahead": 6 * time.Minute} {
		t.Run(name, func(t *testing.T) {
			service := time.Unix(1_800_000_000, 0)
			var f grantsFixture
			f = newGrantsFixture(t, "", func(string) (string, error) {
				return tenMinuteGrant(t, "bot", f.clock.now().Add(-off)), nil
			})
			f.clock.set(service.Add(off))
			require.NoError(t, f.g.Adopt(tenMinuteGrant(t, "bot", service), grantAddr))
			received := f.clock.now()
			require.Equal(t, received.Add(10*time.Minute), f.g.Expires(), "it runs out 10 minutes after it was received")

			f.clock.add(5*time.Minute - time.Second)
			f.g.Step(context.Background())
			require.Zero(t, f.renewer.count(), "not before half its life, by the engine's clock")
			ps, st := f.problemsOf(t)
			require.Empty(t, ps)
			require.Equal(t, RelayConnected, st.State)

			f.clock.add(time.Second)
			f.g.Step(context.Background())
			require.Equal(t, 1, f.renewer.count(), "renewed at half its life")
			require.Equal(t, f.clock.now().Add(10*time.Minute), f.g.Expires())
		})
	}
}

// A grant read from the file at start whose iat is ahead of this machine's
// clock (a clock behind) counts as just received; one older than its whole
// life counts as run out, and renews at once.
func TestAStoredGrantsAgeIsHeldWithinItsLife(t *testing.T) {
	t.Parallel()
	now := time.Unix(1_800_000_000, 0)
	ahead, err := relaygrant.Parse(tenMinuteGrant(t, "bot", now.Add(6*time.Minute)))
	require.NoError(t, err)
	require.Equal(t, now, loadedAt(ahead, now))
	old, err := relaygrant.Parse(tenMinuteGrant(t, "bot", now.Add(-time.Hour)))
	require.NoError(t, err)
	require.Equal(t, now.Add(-10*time.Minute), loadedAt(old, now))
}

// A dial the relay refused GRANT_EXPIRED means the grant ran out by the
// relay's clock: it is renewed at once, before its half life by this
// machine's clock.
func TestAGrantExpiredDialRefusalRenewsAtOnce(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	var f grantsFixture
	f = newGrantsFixture(t, tenMinuteGrant(t, "bot", issued), func(string) (string, error) {
		return tenMinuteGrant(t, "bot", f.clock.now()), nil
	})
	f.clock.add(time.Minute)
	f.g.Step(context.Background())
	require.Zero(t, f.renewer.count())

	f.g.Observe(RelayOutcome{Close: RelayCloseGrantExpired})
	f.g.Token(context.Background())
	require.Equal(t, 1, f.renewer.count(), "the next dial renews first")
	f.g.Step(context.Background())
	require.Equal(t, 1, f.renewer.count(), "and only once")
}

// The token and its expiry are read together: while a renewal replaces the
// grant over and over, every pair names one grant (its expiry is its own
// receipt time plus its life), never one grant's token with another's
// expiry.
func TestTheTokenAndItsExpiryAreReadTogether(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	f := newGrantsFixture(t, tenMinuteGrant(t, "bot", issued), nil)
	ctx := context.Background()
	tokens := make([]string, 0, 50)
	for i := range 50 {
		tokens = append(tokens, tenMinuteGrant(t, "bot", issued.Add(time.Duration(i+1)*time.Second)))
	}
	expiry := map[string]time.Time{}
	var mu sync.Mutex
	done := make(chan struct{})
	go func() {
		defer close(done)
		for _, next := range tokens {
			f.clock.add(time.Second)
			old, err := relaygrant.Parse(f.g.Token(ctx))
			require.NoError(t, err)
			mu.Lock()
			expiry[next] = f.clock.now().Add(10 * time.Minute)
			mu.Unlock()
			require.NoError(t, f.g.renewed(next, old))
		}
	}()
	for {
		select {
		case <-done:
			return
		default:
		}
		token, exp := f.g.TokenAndExpiry(ctx)
		mu.Lock()
		want, ok := expiry[token]
		mu.Unlock()
		if ok {
			require.Equal(t, want, exp, "a token paired with another grant's expiry")
		}
	}
}

// With jitter 0 the renewal lands at 40% of the grant's life, the early
// end of the spread: 4 minutes for a 10-minute grant.
func TestTheRenewalSpreadStartsAt40Percent(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	var f grantsFixture
	f = newGrantsFixture(t, "", func(string) (string, error) {
		return tenMinuteGrant(t, "bot", f.clock.now()), nil
	})
	f.g.jitter = func() float64 { return 0 }
	f.clock.set(issued)
	require.NoError(t, f.g.Adopt(tenMinuteGrant(t, "bot", issued), grantAddr))

	f.clock.add(4*time.Minute - time.Second)
	f.g.Step(context.Background())
	require.Zero(t, f.renewer.count(), "not before 40% of its life")
	f.clock.add(time.Second)
	f.g.Step(context.Background())
	require.Equal(t, 1, f.renewer.count(), "renewed at 40% of its life")
}

// The grant's renewal and expiry are wall times. Go's monotonic reading
// stops while the computer sleeps or its VM is paused; were the receipt
// time to keep it, a grant received before a 20-minute pause would still
// look fresh on waking, and the first dial would present an expired grant.
// So every time the grants keep is stripped of the monotonic reading, even
// from a clock that carries one (time.Now), and once the wall clock passes
// the renewal point the grant is due.
func TestGrantTimesAreWallTimeSoAPauseCounts(t *testing.T) {
	t.Parallel()
	start := time.Now()
	require.Contains(t, start.String(), "m=", "time.Now carries a monotonic reading")
	var mu sync.Mutex
	now := start
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	renewer := &fakeRenewer{next: func(old string) (string, error) {
		return tenMinuteGrant(t, "bot", clock()), nil
	}}
	g := NewRelayGrants(RelayGrantOptions{
		File: &memGrantFile{token: tenMinuteGrant(t, "bot", start)}, Renewer: renewer, EngineID: grantEngine, Agent: "bot",
		Now: clock, Log: slog.New(slog.DiscardHandler), Jitter: func() float64 { return 1 },
	})

	g.mu.Lock()
	received, renewAt, expires := g.received, g.renewAt(), g.localExpiry()
	g.mu.Unlock()
	for name, at := range map[string]time.Time{"received": received, "renewal": renewAt, "expiry": expires, "Expires": g.Expires()} {
		require.NotContains(t, at.String(), "m=", "the grant's %s is a wall time", name)
	}
	require.False(t, g.due(start.Round(0)), "fresh at receipt")

	// The computer wakes after 20 minutes: the wall clock moved on, with no
	// monotonic reading that could say otherwise.
	wake := expires.Add(10 * time.Minute)
	require.True(t, g.due(wake), "past its renewal point by the wall clock")
	mu.Lock()
	now = wake
	mu.Unlock()
	token, exp := g.TokenAndExpiry(context.Background())
	require.Equal(t, 1, renewer.count(), "the dial renews first")
	require.NotEmpty(t, token)
	require.NotContains(t, exp.String(), "m=")
	require.True(t, exp.After(wake), "the dial presents a grant that is still alive")
}
