package handoff

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// network is a web-only check the test flips.
type network struct {
	mu      sync.Mutex
	webOnly bool
	// unknown: the check cannot tell (a DNS or HTTPS failure).
	unknown bool
}

func (n *network) check(context.Context, string) (bool, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.webOnly, !n.unknown
}

func (n *network) set(webOnly bool) { n.mu.Lock(); n.webOnly = webOnly; n.mu.Unlock() }

// relayPathFixture is a relay grant, issued at issued, whose network the
// test sets, renewed with next.
func relayPathFixture(t *testing.T, issued time.Time, webOnly bool, next func(string) (string, error)) (grantsFixture, *network) {
	t.Helper()
	n := &network{webOnly: webOnly}
	f := grantsFixture{file: &memGrantFile{token: grantToken(t, issued)}, renewer: &fakeRenewer{next: next}, clock: newFakeClock(issued)}
	f.g = NewRelayGrants(RelayGrantOptions{
		File: f.file, Renewer: f.renewer, EngineID: grantEngine, Agent: "bot", Now: f.clock.now,
		Log: slog.New(slog.DiscardHandler), Jitter: func() float64 { return 1 }, WebOnly: n.check,
	})
	return f, n
}

// A relay access whose network is no longer web-only: the engine connects
// directly (the grant carries no connection and status has no relay), and
// goes back to the relay once the network is web-only again. The first
// decision after the engine started only sets the path; each later change
// builds the agent's pool anew. The check runs at most every pathMemo, and
// a check that cannot tell keeps the path.
func TestARelayGrantFollowsTheNetworksPath(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	f, n := relayPathFixture(t, issued, false, func(string) (string, error) { return "", ErrUnavailable })
	var rebuilds atomic.Int32
	f.g.OnRebuild(func() { rebuilds.Add(1) })

	f.g.ChoosePath(context.Background())
	require.True(t, f.g.DirectPath())
	require.False(t, f.g.Matches(grantHost, grantPort))
	ps, st := f.problemsOf(t)
	require.Nil(t, st, "no status.relay on the direct path")
	require.Empty(t, ps)
	time.Sleep(10 * time.Millisecond)
	require.Zero(t, rebuilds.Load(), "the first decision after a start is no change: no reload loop")

	n.set(true)
	f.clock.add(time.Minute)
	f.g.Step(context.Background())
	require.True(t, f.g.DirectPath(), "the choice holds for a few minutes")
	n.mu.Lock()
	n.unknown = true
	n.mu.Unlock()
	f.clock.add(pathMemo)
	f.g.Step(context.Background())
	require.True(t, f.g.DirectPath(), "a check that cannot tell keeps the path")

	n.mu.Lock()
	n.unknown = false
	n.mu.Unlock()
	f.g.Step(context.Background())
	require.False(t, f.g.DirectPath())
	require.True(t, f.g.Matches(grantHost, grantPort))
	require.Eventually(t, func() bool { return rebuilds.Load() == 1 }, time.Second, time.Millisecond)
}

// The same check keeps a relay agent on the relay through a failed lookup.
func TestAFailedCheckKeepsTheRelayPath(t *testing.T) {
	t.Parallel()
	f, n := relayPathFixture(t, time.Unix(1_800_000_000, 0), true, nil)
	n.unknown = true
	f.g.ChoosePath(context.Background())
	require.False(t, f.g.DirectPath())
	require.True(t, f.g.Matches(grantHost, grantPort))
}

// On the direct path a relay grant is renewed under a direct grant's
// rules: at any age, and PLAN stops nothing (the engine keeps renewing).
func TestARelayGrantOnTheDirectPathRenewsAsADirectGrant(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	var next string
	f, _ := relayPathFixture(t, issued, false, func(string) (string, error) { return next, nil })
	f.clock.add(90 * 24 * time.Hour)
	next = grantToken(t, f.clock.now())
	f.g.Step(context.Background())
	require.Equal(t, 1, f.renewer.count(), "asked, not refused GRANT_TOO_OLD on this machine")
	require.Equal(t, next, f.file.token)

	plan, _ := relayPathFixture(t, issued, false, func(string) (string, error) { return "", ErrGrantPlan })
	plan.clock.add(12 * time.Hour)
	plan.g.Step(context.Background())
	require.NoError(t, plan.g.Stopped())
	require.NoError(t, plan.g.DialRefusal(false))
	ps, _ := plan.problemsOf(t)
	require.Empty(t, ps, "RELAY_PLAN_LIMIT is the relay path's alone")
	plan.clock.add(time.Hour)
	plan.g.Step(context.Background())
	require.Equal(t, 2, plan.renewer.count(), "PLAN does not stop the renewals")
}

// REVOKED and ACCOUNT_DELETED stop a relay access's agent on the direct
// path too: RELAY_GRANT_REVOKED, tools answer ACCESS_REVOKED, and the stop
// is kept in the grant file across restarts. The exempt logins still
// connect.
func TestAnEndedRelayAccessStopsTheDirectPathAcrossRestarts(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	for _, refusal := range []error{ErrGrantRevoked, ErrAccountDeleted} {
		f, n := relayPathFixture(t, issued, false, func(string) (string, error) { return "", refusal })
		f.clock.add(12 * time.Hour)
		f.g.Step(context.Background())
		requireAccessRevoked(t, f.g.Stopped(), refusal)
		requireAccessRevoked(t, f.g.DialRefusal(false), refusal)
		require.NoError(t, f.g.DialRefusal(true), "an exempt login on the direct path is not stopped")
		ps, _ := f.problemsOf(t)
		require.Equal(t, []string{ProblemRelayGrantRevoked}, codes(ps))
		_, refused := f.file.stored()
		require.Equal(t, refusedCode(refusal), refused)

		restarted := NewRelayGrants(RelayGrantOptions{
			File: f.file, Renewer: f.renewer, EngineID: grantEngine, Agent: "bot", Now: f.clock.now,
			Log: slog.New(slog.DiscardHandler), WebOnly: n.check,
		})
		restarted.Step(context.Background())
		require.True(t, restarted.DirectPath())
		requireAccessRevoked(t, restarted.Stopped(), refusal)
		requireAccessRevoked(t, restarted.DialRefusal(false), refusal)
		ps, _ = grantsFixture{g: restarted}.problemsOf(t)
		require.Equal(t, []string{ProblemRelayGrantRevoked}, codes(ps))
		require.Equal(t, 1, f.renewer.count(), "a restart does not ask again")
	}
}

// GRANT_INVALID and GRANT_TOO_OLD end only the relay path: the engine
// deletes the grant and serves the agent directly and unlinked
// (ACCESS_UNLINKED), and says RELAY_GRANT_REVOKED only once the network is
// web-only again.
func TestARelayGrantTheServiceNoLongerAcceptsOnTheDirectPath(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	for _, refusal := range []error{ErrGrantInvalid, ErrGrantTooOld} {
		f, n := relayPathFixture(t, issued, false, func(string) (string, error) { return "", refusal })
		f.clock.add(12 * time.Hour)
		f.g.Step(context.Background())
		require.Empty(t, f.file.token, refusal)
		require.NoError(t, f.g.Stopped(), refusal)
		require.NoError(t, f.g.DialRefusal(false), refusal)
		ps, _ := f.problemsOf(t)
		require.Equal(t, map[string]string{ProblemAccessUnlinked: "WARNING"}, severities(ps), refusal)

		n.set(true)
		f.clock.add(pathMemo)
		f.g.Step(context.Background())
		var all []string
		ps, _ = f.problemsOf(t)
		for _, p := range ps {
			all = append(all, p.Code)
		}
		require.Equal(t, []string{ProblemRelayGrantRevoked}, all, refusal)
	}
}

// On the relay path the same refusals stay the relay's: nothing is
// unlinked.
func TestARelayGrantTheServiceNoLongerAcceptsOnTheRelayPath(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	f, _ := relayPathFixture(t, issued, true, func(string) (string, error) { return "", ErrGrantInvalid })
	f.clock.add(12 * time.Hour)
	f.g.Step(context.Background())
	require.NotEmpty(t, f.file.token)
	require.True(t, errors.Is(f.g.DialRefusal(false), ErrGrantInvalid))
	ps, _ := f.problemsOf(t)
	require.Equal(t, []string{ProblemRelayGrantRevoked}, codes(ps))
}
