package handoff

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant"
)

// network is a web-only check the test sets.
type network struct {
	mu      sync.Mutex
	webOnly bool
	// unknown: the check cannot tell (a DNS or HTTPS failure).
	unknown bool
	// hang, when set, holds every check until it is closed.
	hang   chan struct{}
	checks int
}

func (n *network) check(ctx context.Context, _ string) (bool, bool) {
	n.mu.Lock()
	n.checks++
	hang := n.hang
	n.mu.Unlock()
	if hang != nil {
		select {
		case <-hang:
		case <-ctx.Done():
		}
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.webOnly, !n.unknown
}

func (n *network) set(webOnly, unknown bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.webOnly, n.unknown = webOnly, unknown
}

func (n *network) count() int { n.mu.Lock(); defer n.mu.Unlock(); return n.checks }

// relayPathFixture is a relay grant, issued at issued and stored with
// path, whose network n is, renewed with next.
func relayPathFixture(t *testing.T, issued time.Time, path string, n *network, next func(string) (string, error)) grantsFixture {
	t.Helper()
	f := grantsFixture{file: &memGrantFile{token: grantToken(t, issued), path: path}, renewer: &fakeRenewer{next: next}, clock: newFakeClock(issued)}
	f.g = f.reopen(n)
	return f
}

// reopen is the grants read again from the file, as at a restart or a
// reload.
func (f grantsFixture) reopen(n *network) *RelayGrants { return f.reopenAs(n, false) }

// reopenAs is reopen at process start (reloaded false) or on a reload.
func (f grantsFixture) reopenAs(n *network, reloaded bool) *RelayGrants {
	return NewRelayGrants(RelayGrantOptions{
		File: f.file, Renewer: f.renewer, EngineID: grantEngine, Agent: "bot", Now: f.clock.now,
		Log: slog.New(slog.DiscardHandler), Jitter: func() float64 { return 1 }, WebOnly: n.check, Reloaded: reloaded,
	})
}

// checkPath runs one path check to its end; false when none started.
func checkPath(g *RelayGrants) bool {
	done := g.StartPathCheck(context.Background())
	if done == nil {
		return false
	}
	<-done
	return true
}

// A relay access whose network is no longer web-only: the engine connects
// directly (the grant carries no connection and status has no relay), keeps
// the path in the grant file, and goes back to the relay once the network
// is web-only again. Each change builds the agent's pool anew. A check that
// cannot tell keeps the path and still counts toward pathMemo.
func TestARelayGrantFollowsTheNetworksPath(t *testing.T) {
	t.Parallel()
	n := &network{}
	f := relayPathFixture(t, time.Unix(1_800_000_000, 0), "", n, func(string) (string, error) { return "", ErrUnavailable })
	var rebuilds atomic.Int32
	f.g.OnRebuild(func() { rebuilds.Add(1) })

	require.True(t, checkPath(f.g))
	require.True(t, f.g.DirectPath())
	require.False(t, f.g.Matches(grantHost, grantPort))
	require.Equal(t, PathDirect, f.file.path)
	ps, st := f.problemsOf(t)
	require.Nil(t, st, "no status.relay on the direct path")
	require.Empty(t, ps)
	require.Eventually(t, func() bool { return rebuilds.Load() == 1 }, time.Second, time.Millisecond)

	n.set(true, false)
	f.clock.add(time.Minute)
	require.False(t, checkPath(f.g), "the choice holds for a few minutes")
	f.clock.add(pathMemo)
	n.set(true, true)
	require.True(t, checkPath(f.g))
	require.True(t, f.g.DirectPath(), "a check that cannot tell keeps the path")

	n.set(true, false)
	f.clock.add(pathMemo)
	require.True(t, checkPath(f.g))
	require.False(t, f.g.DirectPath())
	require.True(t, f.g.Matches(grantHost, grantPort))
	require.Equal(t, PathRelay, f.file.path)
	require.Eventually(t, func() bool { return rebuilds.Load() == 2 }, time.Second, time.Millisecond)
}

// A reload reads the path from the grant file: the pool is built for it
// at once, with no check, the saved path counts as a check (so a network
// that flips never reloads faster than every pathMemo), and the same path
// rebuilds nothing, so a change of path never makes a reload loop.
func TestAReloadKeepsThePathAsACheck(t *testing.T) {
	t.Parallel()
	n := &network{}
	f := relayPathFixture(t, time.Unix(1_800_000_000, 0), PathDirect, n, nil)
	g := f.reopenAs(n, true)
	var rebuilds atomic.Int32
	g.OnRebuild(func() { rebuilds.Add(1) })
	require.True(t, g.DirectPath(), "decided before any check")
	require.False(t, checkPath(g), "the saved path counts as a check")
	f.clock.add(pathMemo)
	require.True(t, checkPath(g))
	require.True(t, g.DirectPath())
	time.Sleep(10 * time.Millisecond)
	require.Zero(t, rebuilds.Load(), "the same path builds nothing anew")
}

// At process start the saved path is used for the pool at once, but is
// checked at once too: a bot that moved to a web-only network while the
// engine was down goes back to the relay without waiting pathMemo.
func TestARestartChecksThePathAtOnce(t *testing.T) {
	t.Parallel()
	n := &network{webOnly: true}
	f := relayPathFixture(t, time.Unix(1_800_000_000, 0), PathDirect, n, nil)
	var rebuilds atomic.Int32
	f.g.OnRebuild(func() { rebuilds.Add(1) })
	require.True(t, f.g.DirectPath(), "the saved path until the check")
	require.True(t, checkPath(f.g), "checked at once")
	require.False(t, f.g.DirectPath())
	require.True(t, f.g.Matches(grantHost, grantPort))
	require.Eventually(t, func() bool { return rebuilds.Load() == 1 }, time.Second, time.Millisecond)
}

// A first check that cannot tell leaves the pool built for the relay; a
// later check that finds the direct path then builds it anew.
func TestALaterDecisionRebuildsAfterAFirstCheckThatCannotTell(t *testing.T) {
	t.Parallel()
	n := &network{unknown: true}
	f := relayPathFixture(t, time.Unix(1_800_000_000, 0), "", n, nil)
	var rebuilds atomic.Int32
	f.g.OnRebuild(func() { rebuilds.Add(1) })
	require.True(t, checkPath(f.g))
	require.False(t, f.g.DirectPath())
	n.set(false, false)
	f.clock.add(pathMemo)
	require.True(t, checkPath(f.g))
	require.True(t, f.g.DirectPath())
	require.Eventually(t, func() bool { return rebuilds.Load() == 1 }, time.Second, time.Millisecond)
}

// A failed check never moves a relay agent off the relay: a lookup that
// fails is not a network that changed.
func TestAFailedCheckKeepsTheRelayPath(t *testing.T) {
	t.Parallel()
	n := &network{webOnly: false, unknown: true}
	f := relayPathFixture(t, time.Unix(1_800_000_000, 0), "", n, nil)
	require.True(t, checkPath(f.g))
	require.False(t, f.g.DirectPath())
	require.True(t, f.g.Matches(grantHost, grantPort))
}

// A check that cannot tell runs at most once every pathMemo, however often
// the renewal loop looks.
func TestACheckThatCannotTellRunsOncePerMemo(t *testing.T) {
	t.Parallel()
	n := &network{unknown: true}
	f := relayPathFixture(t, time.Unix(1_800_000_000, 0), "", n, nil)
	for range 4 {
		checkPath(f.g)
		f.clock.add(time.Minute)
	}
	require.Equal(t, 1, n.count())
	f.clock.add(pathMemo)
	checkPath(f.g)
	require.Equal(t, 2, n.count())
}

// A check that hangs delays neither a renewal nor a dial, and no second
// check starts while it runs.
func TestAHangingCheckDelaysNothing(t *testing.T) {
	t.Parallel()
	hang := make(chan struct{})
	n := &network{hang: hang}
	issued := time.Unix(1_800_000_000, 0)
	var next string
	f := relayPathFixture(t, issued, "", n, func(string) (string, error) { return next, nil })
	done := f.g.StartPathCheck(context.Background())
	require.NotNil(t, done)
	f.clock.add(pathMemo)
	require.Nil(t, f.g.StartPathCheck(context.Background()), "one check at a time")

	f.clock.add(12 * time.Hour)
	next = grantToken(t, f.clock.now())
	renewed := make(chan struct{})
	go func() {
		f.g.Step(context.Background())
		_, _ = f.g.TokenAndExpiry(context.Background())
		_, _ = f.g.Dial(false)
		close(renewed)
	}()
	select {
	case <-renewed:
	case <-time.After(time.Second):
		t.Fatal("the renewal or the dial waited for the check")
	}
	require.Equal(t, next, f.file.token)
	close(hang)
	<-done
}

// A check that ends after the grant changed writes nothing: its result is
// for the grant it was started for.
func TestACheckForAnOldGrantChangesNothing(t *testing.T) {
	t.Parallel()
	hang := make(chan struct{})
	n := &network{hang: hang}
	issued := time.Unix(1_800_000_000, 0)
	f := relayPathFixture(t, issued, "", n, nil)
	done := f.g.StartPathCheck(context.Background())
	require.NotNil(t, done)
	token := grantToken(t, issued.Add(time.Minute))
	require.NoError(t, f.g.Adopt(token, grantAddr))
	close(hang)
	<-done
	require.False(t, f.g.DirectPath(), "the old grant's check does not move the new one")
	require.Equal(t, PathRelay, f.file.path)
	require.Equal(t, token, f.file.token)
}

// On the direct path a relay grant is renewed under a direct grant's
// rules: at any age, never inline by a dial, and PLAN stops nothing (the
// engine keeps renewing).
func TestARelayGrantOnTheDirectPathRenewsAsADirectGrant(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	var next string
	f := relayPathFixture(t, issued, PathDirect, &network{}, func(string) (string, error) { return next, nil })
	f.clock.add(90 * 24 * time.Hour)
	_, _ = f.g.TokenAndExpiry(context.Background())
	require.Zero(t, f.renewer.count(), "a dial never renews it")
	next = grantToken(t, f.clock.now())
	f.g.Step(context.Background())
	require.Equal(t, 1, f.renewer.count(), "asked, not refused GRANT_TOO_OLD on this machine")
	require.Equal(t, next, f.file.token)
	require.Equal(t, PathDirect, f.file.path, "a renewal keeps the path")

	plan := relayPathFixture(t, issued, PathDirect, &network{}, func(string) (string, error) { return "", ErrGrantPlan })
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

// A change to the direct path clears the relay path's refusals that did
// not end the access: PLAN applies to the relay alone.
func TestAChangeToTheDirectPathClearsARelayRefusal(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	n := &network{webOnly: true}
	f := relayPathFixture(t, issued, "", n, func(string) (string, error) { return "", ErrGrantPlan })
	f.clock.add(12 * time.Hour)
	f.g.Step(context.Background())
	_, err := f.g.Refusal()
	require.ErrorIs(t, err, ErrGrantPlan)
	n.set(false, false)
	require.True(t, checkPath(f.g))
	_, err = f.g.Refusal()
	require.NoError(t, err)
	require.NoError(t, f.g.DialRefusal(false))
	f.clock.add(time.Hour)
	f.g.Step(context.Background())
	require.Equal(t, 2, f.renewer.count(), "renewing again on the direct path")
}

// REVOKED and ACCOUNT_DELETED stop a relay access's agent on the direct
// path too: RELAY_GRANT_REVOKED, tools answer ACCESS_REVOKED, and the stop
// and the path are kept in the grant file across restarts. The exempt
// logins still connect.
func TestAnEndedRelayAccessStopsTheDirectPathAcrossRestarts(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	for _, refusal := range []error{ErrGrantRevoked, ErrAccountDeleted} {
		f := relayPathFixture(t, issued, PathDirect, &network{}, func(string) (string, error) { return "", refusal })
		f.clock.add(12 * time.Hour)
		f.g.Step(context.Background())
		requireAccessRevoked(t, f.g.Stopped(), refusal)
		requireAccessRevoked(t, f.g.DialRefusal(false), refusal)
		require.NoError(t, f.g.DialRefusal(true), "an exempt login on the direct path is not stopped")
		ps, _ := f.problemsOf(t)
		require.Equal(t, []string{ProblemRelayGrantRevoked}, codes(ps))
		require.Equal(t, refusedCode(refusal), f.file.refused)
		require.Equal(t, PathDirect, f.file.path)

		restarted := f.reopen(&network{})
		require.True(t, restarted.DirectPath())
		requireAccessRevoked(t, restarted.Stopped(), refusal)
		require.NoError(t, restarted.DialRefusal(true))
		ps, _ = grantsFixture{g: restarted}.problemsOf(t)
		require.Equal(t, []string{ProblemRelayGrantRevoked}, codes(ps))
		restarted.Step(context.Background())
		require.Equal(t, 1, f.renewer.count(), "a restart does not ask again")
	}
}

// GRANT_INVALID and GRANT_TOO_OLD end only the relay path: the engine
// deletes the grant and serves the agent directly and unlinked
// (ACCESS_UNLINKED), and says RELAY_GRANT_REVOKED, naming the refusal, only
// once the network is web-only again. The grant file keeps all of it, so a
// restart or a reload keeps the problem.
func TestARelayGrantTheServiceNoLongerAcceptsOnTheDirectPath(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	for refusal, reason := range map[error]string{ErrGrantInvalid: "GRANT_INVALID", ErrGrantTooOld: "GRANT_TOO_OLD"} {
		n := &network{}
		f := relayPathFixture(t, issued, PathDirect, n, func(string) (string, error) { return "", refusal })
		f.clock.add(12 * time.Hour)
		f.g.Step(context.Background())
		require.Empty(t, f.file.token, refusal)
		require.Equal(t, &relaygrant.Unlinked{Host: grantHost, Port: grantPort, Relay: true, Reason: reason}, f.file.unlinked, refusal)
		require.NoError(t, f.g.Stopped(), refusal)
		require.NoError(t, f.g.DialRefusal(false), refusal)
		ps, _ := f.problemsOf(t)
		require.Equal(t, map[string]string{ProblemAccessUnlinked: "WARNING"}, severities(ps), refusal)

		n.set(true, false)
		f.clock.add(pathMemo)
		require.True(t, checkPath(f.g), refusal)
		ps, _ = f.problemsOf(t)
		require.Equal(t, []string{ProblemRelayGrantRevoked}, codes(ps), refusal)
		require.Contains(t, ps[0].Message, refusal.Error(), "the message names the refusal")

		restarted := f.reopen(n)
		ps, _ = grantsFixture{g: restarted}.problemsOf(t)
		require.Equal(t, []string{ProblemRelayGrantRevoked}, codes(ps), "a restart keeps it")
	}
}

// On the relay path the same refusals stay the relay's: nothing is
// unlinked.
func TestARelayGrantTheServiceNoLongerAcceptsOnTheRelayPath(t *testing.T) {
	t.Parallel()
	f := relayPathFixture(t, time.Unix(1_800_000_000, 0), "", &network{webOnly: true}, func(string) (string, error) { return "", ErrGrantInvalid })
	f.clock.add(12 * time.Hour)
	f.g.Step(context.Background())
	require.NotEmpty(t, f.file.token)
	require.ErrorIs(t, f.g.DialRefusal(false), ErrGrantInvalid)
	ps, _ := f.problemsOf(t)
	require.Equal(t, []string{ProblemRelayGrantRevoked}, codes(ps))
}

// A check's result is dropped while a renewal, an adopt or a stop holds
// the grant: it never overwrites the file another writer is writing.
func TestACheckDropsItsResultWhileTheGrantIsBeingWritten(t *testing.T) {
	t.Parallel()
	hang := make(chan struct{})
	n := &network{hang: hang}
	f := relayPathFixture(t, time.Unix(1_800_000_000, 0), "", n, nil)
	done := f.g.StartPathCheck(context.Background())
	require.NotNil(t, done)
	f.g.stepTurn <- struct{}{} // a writer holds the grant
	close(hang)
	<-done
	<-f.g.stepTurn
	require.False(t, f.g.DirectPath(), "dropped")
	require.Empty(t, f.file.path)
	f.clock.add(pathMemo)
	require.True(t, checkPath(f.g), "the next check comes after pathMemo")
	require.True(t, f.g.DirectPath())
}

// A stop and a change of path that land together keep the stop: the
// refusal is never erased from the grant file.
func TestAChangeOfPathNeverErasesAStop(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	for range 50 {
		f := relayPathFixture(t, issued, "", &network{}, func(string) (string, error) { return "", ErrGrantRevoked })
		f.clock.add(12 * time.Hour)
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); checkPath(f.g) }()
		go func() { defer wg.Done(); f.g.Step(context.Background()) }()
		wg.Wait()
		require.Equal(t, RefusedRevoked, f.file.refused)
		requireAccessRevoked(t, f.g.Stopped())
		requireAccessRevoked(t, f.reopen(&network{}).Stopped(), "a restart keeps the stop")
	}
}

// An adopt and a check of the old grant that land together keep the
// adopted grant.
func TestACheckNeverWipesAnAdoptedGrant(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	for range 50 {
		f := relayPathFixture(t, issued, "", &network{}, nil)
		token := grantToken(t, issued.Add(time.Minute))
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); checkPath(f.g) }()
		go func() { defer wg.Done(); require.NoError(t, f.g.Adopt(token, grantAddr)) }()
		wg.Wait()
		require.Equal(t, token, f.file.token)
		require.Equal(t, token, f.reopen(&network{}).token)
	}
}

// Once the renewal loop's context ended (the engine stops or reloads), a
// check that returns afterwards writes nothing: a new instance owns the
// grant file.
func TestACheckThatOutlivesTheRenewalLoopWritesNothing(t *testing.T) {
	t.Parallel()
	hang := make(chan struct{})
	n := &network{hang: hang}
	f := relayPathFixture(t, time.Unix(1_800_000_000, 0), "", n, nil)
	ctx, cancel := context.WithCancel(context.Background())
	done := f.g.StartPathCheck(ctx)
	require.NotNil(t, done)
	cancel()
	<-done
	close(hang)
	require.False(t, f.g.DirectPath())
	require.Empty(t, f.file.path)
	require.Equal(t, 0, f.file.saves)
}

// A removal with a bot's removal link leaves the database's relay access
// live until the bot's engine reported its removal (CONTRACT.md, Connect,
// The removal hand-off): the login that confirms the agent's role is gone
// still goes through the relay, before and after a renewal, and the
// database itself answers it. Once the access ended, the relay path
// refuses that login too, as before.
func TestARemovalLoginGoesThroughTheRelayWhileItsGrantIsLive(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	var ended atomic.Bool
	f := relayPathFixture(t, issued, PathRelay, &network{webOnly: true}, func(string) (string, error) {
		if ended.Load() {
			return "", ErrGrantRevoked
		}
		return grantToken(t, issued.Add(12*time.Hour)), nil
	})
	direct, err := f.g.Dial(true)
	require.False(t, direct, "on the relay path")
	require.NoError(t, err, "a live grant dials the relay")

	f.clock.add(12 * time.Hour)
	f.g.Step(context.Background())
	require.Equal(t, 1, f.renewer.count())
	direct, err = f.g.Dial(true)
	require.False(t, direct)
	require.NoError(t, err, "a renewed grant dials the relay")

	ended.Store(true)
	f.clock.add(12 * time.Hour)
	f.g.Step(context.Background())
	requireAccessRevoked(t, f.g.DialRefusal(true), "an ended access's relay is refused whoever dials")
}
