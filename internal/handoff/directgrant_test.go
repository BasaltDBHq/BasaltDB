package handoff

import (
	"context"
	"errors"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant/relaygranttest"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
)

// directToken is a direct access's grant for the fixture's database,
// issued at issued, living a day.
func directToken(t *testing.T, issued time.Time) string {
	t.Helper()
	c := relaygranttest.Direct(grantEngine, grantHost, grantPort)
	c.Iat, c.Exp = issued.Unix(), issued.Add(24*time.Hour).Unix()
	return relaygranttest.Token(t, c)
}

// requireAccessRevoked checks err is the tool error UNAVAILABLE reason
// ACCESS_REVOKED.
func requireAccessRevoked(t *testing.T, err error, msg ...any) {
	t.Helper()
	var te *toolresult.ToolError
	require.ErrorAs(t, err, &te, msg...)
	require.Equal(t, guidance.CodeUnavailable, te.Code)
	require.Equal(t, guidance.ReasonAccessRevoked, te.Reason)
}

// severities is each problem's severity, by code.
func severities(ps []guidance.Problem) map[string]string {
	out := map[string]string{}
	for _, p := range ps {
		out[p.Code] = p.Severity
	}
	return out
}

// A direct grant is taken only for this engine, this agent and the address
// the engine linked; it never carries a connection (Matches) and gives no
// status.relay. Adopt, the relay path's, never takes one.
func TestADirectGrantIsTakenOnlyForTheLinkedAddress(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	f := newGrantsFixture(t, "", nil)
	other := relaygranttest.Direct("BBBBBBBBBBBBBBBBBBBBBB", grantHost, grantPort)
	otherAgent := relaygranttest.Direct(grantEngine, grantHost, grantPort)
	otherAgent.Agent = "other_bot"
	for name, token := range map[string]string{
		"a relay grant":      grantToken(t, issued),
		"another engine":     relaygranttest.Token(t, other),
		"another agent":      relaygranttest.Token(t, otherAgent),
		"another host":       relaygranttest.Token(t, relaygranttest.Direct(grantEngine, "db.zzzzzzzzzzzzzzzzzzzz.supabase.co", grantPort)),
		"not a grant at all": "a.b.c",
	} {
		require.ErrorIs(t, f.g.AdoptDirect(token, grantAddr), ErrGrantNotOurs, name)
	}
	require.ErrorIs(t, f.g.Adopt(directToken(t, issued), grantAddr), ErrGrantNotOurs, "the relay path never takes a direct grant")
	require.Empty(t, f.file.token)

	direct := directToken(t, issued)
	require.NoError(t, f.g.AdoptDirect(direct, grantAddr))
	token, refused := f.file.stored()
	require.Equal(t, direct, token)
	require.Empty(t, refused)
	require.False(t, f.g.Matches(grantHost, grantPort), "a direct grant carries no connection through the relay")
	ps, st := f.problemsOf(t)
	require.Empty(t, ps)
	require.Nil(t, st, "a direct grant never produces status.relay")
	require.NoError(t, f.g.Stopped())
}

// A direct grant keeps only a relay grant of its own access. A direct
// grant of another access for the same database replaces the relay grant:
// the console ended the old access when the new one became active, so the
// agent goes on directly, stoppable through the new access.
func TestADirectGrantReplacesTheRelayGrantOfAnotherAccess(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	relay := grantToken(t, issued)
	f := newGrantsFixture(t, relay, nil)
	require.NoError(t, f.g.AdoptDirect(directToken(t, issued), grantAddr))
	require.Equal(t, relay, f.file.token, "the same access keeps its relay grant")
	require.True(t, f.g.Matches(grantHost, grantPort))

	another := relaygranttest.Direct(grantEngine, grantHost, grantPort)
	another.AccessID = "acc1AAAAAAAAAAAAAAAAAA"
	token := relaygranttest.Token(t, another)
	require.NoError(t, f.g.AdoptDirect(token, grantAddr))
	require.Equal(t, token, f.file.token, "a new access on the same database replaces it")
	require.False(t, f.g.Matches(grantHost, grantPort))
	require.True(t, f.g.DirectPath())
}

// A link of a new access to the relay grant's database that brought no
// direct grant forgets the relay grant, so the old access's REVOKED (the
// console ended it) never stops the agent; a stop that came first goes
// with it. A relay grant whose access was revoked, with no new link, still
// stops the agent.
func TestASupersedingLinkForgetsTheRelayGrant(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	f := newGrantsFixture(t, grantToken(t, issued), func(string) (string, error) { return "", ErrGrantRevoked })
	require.NoError(t, f.g.Supersede(grantAddr))
	require.Empty(t, f.file.token)
	f.clock.add(12 * time.Hour)
	f.g.Step(context.Background())
	require.Zero(t, f.renewer.count(), "nothing left to renew")
	require.NoError(t, f.g.Stopped(), "R's REVOKED after a superseding link never stops the agent")
	require.NoError(t, f.g.DialRefusal(false))
	ps, _ := f.problemsOf(t)
	require.Equal(t, []string{ProblemAccessUnlinked}, codes(ps))
	require.NoError(t, f.reopen(&network{}).Stopped(), "a restart keeps it so")

	stopped := newGrantsFixture(t, grantToken(t, issued), func(string) (string, error) { return "", ErrGrantRevoked })
	stopped.clock.add(12 * time.Hour)
	stopped.g.Step(context.Background())
	requireAccessRevoked(t, stopped.g.Stopped(), "a genuinely revoked relay access with no new link stops the agent")
	require.NoError(t, stopped.g.Supersede(grantAddr))
	require.NoError(t, stopped.g.Stopped(), "a new link to the database lifts the old access's stop")

	other := newGrantsFixture(t, grantToken(t, issued), nil)
	require.NoError(t, other.g.Supersede(setupcode.Address{Host: "db.zzzzzzzzzzzzzzzzzzzz.supabase.co", Port: grantPort}))
	require.NotEmpty(t, other.file.token, "a link to another database changes nothing")
	direct := newGrantsFixture(t, directToken(t, issued), nil)
	require.NoError(t, direct.g.Supersede(grantAddr))
	require.NotEmpty(t, direct.file.token, "a direct grant is not a relay grant")
}

// A refused relay grant does not hold its database: a direct grant for it
// replaces it, so an agent whose relay grant was refused can be set up
// again with a code that has a target.
func TestADirectGrantReplacesARefusedRelayGrant(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	for _, refusal := range []error{ErrGrantPlan, ErrGrantInvalid} {
		f := newGrantsFixture(t, grantToken(t, issued), func(string) (string, error) { return "", refusal })
		f.clock.add(12 * time.Hour)
		f.g.Step(context.Background())
		_, err := f.g.Refusal()
		require.ErrorIs(t, err, refusal)
		token := directToken(t, f.clock.now())
		require.NoError(t, f.g.AdoptDirect(token, grantAddr), refusal)
		require.Equal(t, token, f.file.token, refusal)
		require.NoError(t, f.g.DialRefusal(false), refusal)
	}
}

// A grant of an access that ended here is never taken again: only a new
// access, with a new access id, lifts the stop.
func TestAnEndedAccessIsNeverAdoptedAgain(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	f := newGrantsFixture(t, directToken(t, issued), func(string) (string, error) { return "", ErrGrantRevoked })
	f.clock.add(12 * time.Hour)
	f.g.Step(context.Background())
	stopped := f.file.token
	require.ErrorIs(t, f.g.AdoptDirect(directToken(t, f.clock.now()), grantAddr), ErrGrantNotOurs)
	require.Equal(t, stopped, f.file.token)
	requireAccessRevoked(t, f.g.Stopped())

	fresh := relaygranttest.Direct(grantEngine, grantHost, grantPort)
	fresh.AccessID = "acc1AAAAAAAAAAAAAAAAAA"
	require.NoError(t, f.g.AdoptDirect(relaygranttest.Token(t, fresh), grantAddr))
	require.NoError(t, f.g.Stopped())
}

// A direct grant is never renewed inline by a new connection: only the
// renewal loop renews it, so a connect service that hangs never delays a
// dial.
func TestAHangingRenewalNeverDelaysADirectDial(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	hang := make(chan struct{})
	t.Cleanup(func() { close(hang) })
	f := newGrantsFixture(t, directToken(t, issued), func(string) (string, error) { <-hang; return "", ErrUnavailable })
	f.clock.add(12 * time.Hour)
	done := make(chan string, 1)
	go func() {
		token, _ := f.g.TokenAndExpiry(context.Background())
		done <- token
	}()
	select {
	case token := <-done:
		require.Equal(t, f.file.token, token)
	case <-time.After(time.Second):
		t.Fatal("a dial waited for the renewal")
	}
	require.Zero(t, f.renewer.count())
}

// REVOKED and ACCOUNT_DELETED stop a direct agent: status says
// ACCESS_REVOKED, every new connection and tool answers UNAVAILABLE reason
// ACCESS_REVOKED, the agent's pool is rebuilt, renewing stops, and the
// stop is kept in the grant file, so a restart keeps it without asking
// again. Only a new grant lifts it.
func TestAnEndedAccessStopsADirectAgentAcrossRestarts(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	for _, tc := range []struct {
		err     error
		refused string
		person  string
	}{
		{ErrGrantRevoked, RefusedRevoked, "revoked in your BasaltVault account"},
		{ErrAccountDeleted, RefusedAccountDeleted, "account was deleted"},
	} {
		direct := directToken(t, issued)
		f := newGrantsFixture(t, direct, func(string) (string, error) { return "", tc.err })
		rebuilt := make(chan struct{}, 1)
		f.g.OnRebuild(func() { rebuilt <- struct{}{} })
		require.NoError(t, f.g.Stopped(), "served until a renewal is refused")
		f.clock.add(12 * time.Hour)
		f.g.Step(context.Background())

		requireAccessRevoked(t, f.g.Stopped())
		requireAccessRevoked(t, f.g.DialRefusal(false))
		require.NoError(t, f.g.DialRefusal(true), "the login that sets the agent up again is exempt")
		problem, err := f.g.Refusal()
		require.Equal(t, ProblemAccessRevoked, problem)
		require.ErrorIs(t, err, tc.err)
		token, refused := f.file.stored()
		require.Equal(t, direct, token)
		require.Equal(t, tc.refused, refused)
		select {
		case <-rebuilt:
		case <-time.After(time.Second):
			t.Fatal("the agent's pool is rebuilt when the agent stops")
		}

		r := f.g.For(grantHost, grantPort)
		ps := guidance.Problems{Cmds: guidance.NewCommands("bot", "", "/etc/basalt/engine.json", "linux", guidance.ServiceManager{
			StartCommand: func(string) string { return "basalt start" }, RestartArgs: func(string) []string { return []string{"restart"} },
		})}
		require.True(t, r.AddProblem(&ps), "the problem says why the database is not reached")
		list, err := ps.Sorted()
		require.NoError(t, err)
		require.Equal(t, []string{ProblemAccessRevoked}, codes(list))
		require.Equal(t, "ERROR", list[0].Severity)
		require.Contains(t, list[0].PersonMessage, tc.person)
		require.Nil(t, r.Status())
		requireAccessRevoked(t, r.Stopped())

		f.clock.add(time.Hour)
		f.g.Step(context.Background())
		require.Equal(t, 1, f.renewer.count(), "a stopped agent is not renewed")

		restarted := NewRelayGrants(RelayGrantOptions{File: f.file, Renewer: f.renewer, EngineID: grantEngine, Agent: "bot", Now: f.clock.now, Log: slog.New(slog.DiscardHandler)})
		requireAccessRevoked(t, restarted.Stopped())
		restarted.Step(context.Background())
		require.Equal(t, 1, f.renewer.count(), "a restart does not ask again")

		fresh := relaygranttest.Direct(grantEngine, grantHost, grantPort)
		fresh.AccessID = "acc1AAAAAAAAAAAAAAAAAA"
		require.NoError(t, restarted.AdoptDirect(relaygranttest.Token(t, fresh), grantAddr))
		require.NoError(t, restarted.Stopped(), "a new access's grant for the agent's database lifts the stop")
		_, refused = f.file.stored()
		require.Empty(t, refused)
	}
}

// Nothing but an ended access stops a direct agent: an outage, a refusal
// to wait, a clock off, PLAN (which never applies to a direct access) and a
// renewal that is not the same grant leave the grant, and the engine tries
// again.
func TestOnlyAnEndedAccessStopsADirectAgent(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	relay := grantToken(t, issued.Add(12*time.Hour))
	for name, renew := range map[string]func(string) (string, error){
		"unavailable":     func(string) (string, error) { return "", ErrUnavailable },
		"rate limited":    func(string) (string, error) { return "", &RateLimitedError{After: time.Minute} },
		"clock skew":      func(string) (string, error) { return "", ErrClockSkew },
		"unimplemented":   func(string) (string, error) { return "", ErrUnimplemented },
		"no answer":       func(string) (string, error) { return "", errors.New("connection refused") },
		"plan":            func(string) (string, error) { return "", ErrGrantPlan },
		"a relay renewal": func(string) (string, error) { return relay, nil },
	} {
		direct := directToken(t, issued)
		f := newGrantsFixture(t, direct, renew)
		f.clock.add(12 * time.Hour)
		f.g.Step(context.Background())
		require.NoError(t, f.g.Stopped(), name)
		require.NoError(t, f.g.DialRefusal(false), name)
		token, refused := f.file.stored()
		require.Equal(t, direct, token, name)
		require.Empty(t, refused, name)
		ps, _ := f.problemsOf(t)
		require.Empty(t, ps, name)
	}
}

// A grant that expires stops nothing, however long ago: a direct access's
// grant renews at any age, without the relay grant's 7-day window.
func TestADirectGrantRenewsAtAnyAge(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	var next string
	f := newGrantsFixture(t, directToken(t, issued), func(string) (string, error) { return next, nil })
	f.clock.add(90 * 24 * time.Hour)
	next = directToken(t, f.clock.now())
	f.g.Step(context.Background())
	require.Equal(t, 1, f.renewer.count(), "asked, not refused GRANT_TOO_OLD on this machine")
	require.Equal(t, next, f.file.token)
	require.NoError(t, f.g.Stopped())
}

// GRANT_INVALID, and GRANT_TOO_OLD from a service that still checks the
// age, mean the service no longer accepts the grant, not that the access
// ended: the engine deletes it and serves the agent unlinked, with the
// warning ACCESS_UNLINKED, which does not say the database is unreachable.
func TestADirectGrantTheServiceNoLongerAcceptsIsDeleted(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	for _, refusal := range []error{ErrGrantInvalid, ErrGrantTooOld} {
		f := newGrantsFixture(t, directToken(t, issued), func(string) (string, error) { return "", refusal })
		f.clock.add(12 * time.Hour)
		f.g.Step(context.Background())
		require.NoError(t, f.g.Stopped(), refusal)
		require.NoError(t, f.g.DialRefusal(false), refusal)
		token, refused := f.file.stored()
		require.Empty(t, token, refusal)
		require.Empty(t, refused, refusal)
		require.Equal(t, &relaygrant.Unlinked{Host: grantHost, Port: grantPort, Reason: unlinkReason(refusal)}, f.file.unlinked, "the file keeps the warning's database")

		r := f.g.For(grantHost, grantPort)
		ps := guidance.Problems{Cmds: guidance.NewCommands("bot", "", "/etc/basalt/engine.json", "linux", guidance.ServiceManager{
			StartCommand: func(string) string { return "basalt start" }, RestartArgs: func(string) []string { return []string{"restart"} },
		})}
		require.False(t, r.AddProblem(&ps), "a warning: the database is still reached")
		list, err := ps.Sorted()
		require.NoError(t, err)
		require.Equal(t, map[string]string{ProblemAccessUnlinked: "WARNING"}, severities(list), refusal)

		// A restart, or any reload, keeps the warning.
		restarted := NewRelayGrants(RelayGrantOptions{File: f.file, EngineID: grantEngine, Agent: "bot", Now: f.clock.now, Log: slog.New(slog.DiscardHandler)})
		ps3, _ := grantsFixture{g: restarted}.problemsOf(t)
		require.Equal(t, []string{ProblemAccessUnlinked}, codes(ps3), refusal)
		// Once the agent's database changed, the warning goes with it.
		restarted.Follow(func() []setupcode.Address {
			return []setupcode.Address{{Host: "db.zzzzzzzzzzzzzzzzzzzz.supabase.co", Port: grantPort}}
		})
		ps3, _ = grantsFixture{g: restarted}.problemsOf(t)
		require.Empty(t, ps3, refusal)
		require.Nil(t, f.file.unlinked, refusal)
		f.file.unlinked = &relaygrant.Unlinked{Host: grantHost, Port: grantPort}

		require.NoError(t, f.g.AdoptDirect(directToken(t, f.clock.now()), grantAddr))
		ps2, _ := f.problemsOf(t)
		require.Empty(t, ps2, "a new grant links the agent again")
	}
}

// A grant follows the agent's database: one for a database the agent's
// credential (or its .pending credential) no longer names is deleted with
// its stop, so a revoke of an access the agent no longer uses stops
// nothing. A grant for the database in use, or for the .pending one, is
// kept; nil databases (no credential yet) checks nothing.
func TestAGrantFollowsTheAgentsDatabase(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	other := setupcode.Address{Host: "db.zzzzzzzzzzzzzzzzzzzz.supabase.co", Port: 5432, Database: "postgres"}

	f := newGrantsFixture(t, directToken(t, issued), nil)
	f.file.refused = RefusedRevoked
	f.g = NewRelayGrants(RelayGrantOptions{File: f.file, EngineID: grantEngine, Agent: "bot", Now: f.clock.now, Log: slog.New(slog.DiscardHandler)})
	requireAccessRevoked(t, f.g.Stopped())

	f.g.Follow(nil)
	requireAccessRevoked(t, f.g.Stopped(), "no credential yet: nothing is checked")
	f.g.Follow(func() []setupcode.Address { return []setupcode.Address{other, grantAddr} })
	requireAccessRevoked(t, f.g.Stopped(), "the .pending credential's database keeps it")
	f.g.Follow(func() []setupcode.Address { return []setupcode.Address{other} })
	require.NoError(t, f.g.Stopped(), "the agent moved: the old access's stop does not apply")
	token, refused := f.file.stored()
	require.Empty(t, token)
	require.Empty(t, refused)
	ps, _ := f.problemsOf(t)
	require.Empty(t, ps, "deleted for a move, not unlinked")

	// The check runs again at every renewal step.
	var moved bool
	g := newGrantsFixture(t, directToken(t, issued), func(string) (string, error) { return "", ErrGrantRevoked })
	g.g.Follow(func() []setupcode.Address {
		if moved {
			return []setupcode.Address{other}
		}
		return []setupcode.Address{grantAddr}
	})
	moved = true
	g.clock.add(12 * time.Hour)
	g.g.Step(context.Background())
	require.Zero(t, g.renewer.count(), "a grant for a database the agent left is not renewed")
	require.NoError(t, g.g.Stopped())
}

// On the relay path an ended access (REVOKED, ACCOUNT_DELETED) stops the
// agent too: its problem stays RELAY_GRANT_REVOKED, its tools answer
// ACCESS_REVOKED, and it is kept across restarts. PLAN stays in memory and
// is not an ended access.
func TestAnEndedAccessOnTheRelayPathIsKeptAcrossRestarts(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	f := newGrantsFixture(t, grantToken(t, issued), func(string) (string, error) { return "", ErrGrantRevoked })
	f.clock.add(12 * time.Hour)
	f.g.Step(context.Background())
	ps, _ := f.problemsOf(t)
	require.Equal(t, []string{ProblemRelayGrantRevoked}, codes(ps))
	requireAccessRevoked(t, f.g.Stopped())
	requireAccessRevoked(t, f.g.DialRefusal(true), "the relay refuses an ended access's grant whoever dials")
	_, refused := f.file.stored()
	require.Equal(t, RefusedRevoked, refused)

	restarted := NewRelayGrants(RelayGrantOptions{File: f.file, Renewer: f.renewer, EngineID: grantEngine, Agent: "bot", Now: f.clock.now, Log: slog.New(slog.DiscardHandler)})
	requireAccessRevoked(t, restarted.Stopped())
	ps, _ = grantsFixture{g: restarted}.problemsOf(t)
	require.Equal(t, []string{ProblemRelayGrantRevoked}, codes(ps))

	plan := newGrantsFixture(t, grantToken(t, issued), func(string) (string, error) { return "", ErrGrantPlan })
	plan.clock.add(12 * time.Hour)
	plan.g.Step(context.Background())
	require.NoError(t, plan.g.Stopped())
	require.Error(t, plan.g.DialRefusal(false))
	_, refused = plan.file.stored()
	require.Empty(t, refused)
}

// An unknown refused value in the file stops nothing.
func TestAnUnknownStoredRefusalStopsNothing(t *testing.T) {
	t.Parallel()
	f := newGrantsFixture(t, directToken(t, time.Unix(1_800_000_000, 0)), nil)
	f.file.refused = "SOMETHING_ELSE"
	g := NewRelayGrants(RelayGrantOptions{File: f.file, EngineID: grantEngine, Agent: "bot", Now: f.clock.now, Log: slog.New(slog.DiscardHandler)})
	require.NoError(t, g.Stopped())
}
