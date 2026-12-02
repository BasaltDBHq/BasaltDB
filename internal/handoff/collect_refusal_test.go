package handoff

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
)

// A web-only setup's collect that the account refuses (CONTRACT.md,
// Accounts on the connect service, Sign-in for a web-only setup).

// refusedPending is a web-only connect-only setup whose collects answer
// err, with its collector and clock.
func refusedPending(t *testing.T, err error) (*Pending, *fakeCollector, *clock) {
	t.Helper()
	c := &clock{now: fixtureMade.Add(time.Minute)}
	f := newGrantsFixture(t, "", nil)
	s := fixtureSetup()
	s.Network = setupcode.NetworkWebOnly
	col := &fakeCollector{addr: grantAddr, relayGrant: grantToken(t, c.Now()), err: err}
	p, perr := New(Options{
		Agent: "lead_bot", Setup: s, Prober: &fakeProber{}, Files: &fakeFiles{setup: &s, secret: "the-real-password"},
		Collector: col, Changed: func() {}, Log: slog.New(slog.DiscardHandler), Now: c.Now,
		Path:   &PathChooser{Check: func(context.Context, string) bool { return true }, Now: c.Now},
		Grants: f.g,
	})
	require.NoError(t, perr)
	return p, col, c
}

// connectOnlyProblemsOf is status's problems for p's state now.
func connectOnlyProblemsOf(t *testing.T, p *Pending) []guidance.Problem {
	t.Helper()
	ps := guidance.Problems{Cmds: guidance.NewCommands("bot", "", "/etc/basalt/engine.json", "linux", guidance.ServiceManager{
		StartCommand: func(string) string { return "basalt start" }, RestartArgs: func(string) []string { return []string{"restart"} },
	})}
	ConnectOnlyProblems(p.State(), &ps, fixtureMade)
	list, err := ps.Sorted()
	require.NoError(t, err)
	return list
}

// DATABASE_LIMIT at collect is RELAY_PLAN_LIMIT with its next steps, and
// the engine keeps polling: once the person frees a database, the next
// collect hands over the address and the grant.
func TestACollectRefusedForTheLimitIsAProblemWithNextSteps(t *testing.T) {
	t.Parallel()
	p, col, c := refusedPending(t, ErrDatabaseLimit)
	p.Step(context.Background())
	st := p.State()
	require.Equal(t, PhaseWaiting, st.Phase)
	require.Equal(t, ProblemRelayPlanLimit, st.Problem)
	list := connectOnlyProblemsOf(t, p)
	require.Equal(t, []string{ProblemRelayPlanLimit}, codes(list), "the refusal replaces the waiting-for-the-page problem: the setup ran")
	require.Contains(t, list[0].Message, "limits allow")
	require.Contains(t, list[0].PersonMessage, "Remove another database")
	require.NotEmpty(t, list[0].NextSteps)
	require.Equal(t, "END_TURN", list[0].NextSteps[len(list[0].NextSteps)-1].Action)

	wait, ok := p.nextWait()
	require.True(t, ok, "still polling")
	require.Equal(t, fastEvery, wait)
	col.mu.Lock()
	col.err = nil
	col.mu.Unlock()
	c.advance(fastEvery)
	p.Step(context.Background())
	require.Equal(t, PhaseConfirm, p.State().Phase, "the next collect got the address")
	require.Equal(t, 2, col.calls)
}

// ACCESS_OTHER_ACCOUNT, ACCOUNT_DELETED and REVOKED at collect are
// RELAY_GRANT_REVOKED, whose messages say which, with a new link as the
// next step; the other account is never named.
func TestACollectRefusedForTheAccountIsGrantRevoked(t *testing.T) {
	t.Parallel()
	for err, says := range map[error]string{
		ErrAccessOtherAccount: "belongs to another BasaltVault account",
		ErrAccountDeleted:     "account was deleted",
		ErrGrantRevoked:       "turned off",
	} {
		p, _, _ := refusedPending(t, err)
		p.Step(context.Background())
		list := connectOnlyProblemsOf(t, p)
		require.Equal(t, []string{ProblemRelayGrantRevoked}, codes(list), says)
		require.Contains(t, list[0].PersonMessage, says)
		require.Equal(t, "RUN_COMMAND", list[0].NextSteps[0].Action, says)
		_, ok := p.nextWait()
		require.True(t, ok, "still polling while the hold lives")
	}
}

// An account service that does not answer (the code unavailable) is no
// refusal: no problem, and the engine collects again on its cadence. A
// refusal seen before stays until a collect answers otherwise.
func TestACollectWithTheAccountServiceDownKeepsPolling(t *testing.T) {
	t.Parallel()
	p, col, c := refusedPending(t, ErrUnavailable)
	p.Step(context.Background())
	st := p.State()
	require.Equal(t, PhaseWaiting, st.Phase)
	require.Empty(t, st.Problem)
	require.Nil(t, st.Refusal)
	for _, pr := range connectOnlyProblemsOf(t, p) {
		require.NotEqual(t, ProblemRelayPlanLimit, pr.Code)
		require.NotEqual(t, ProblemRelayGrantRevoked, pr.Code)
	}
	wait, ok := p.nextWait()
	require.True(t, ok)
	require.Equal(t, fastEvery, wait)
	c.advance(fastEvery)
	p.Step(context.Background())
	require.Equal(t, 2, col.calls, "collected again")

	col.mu.Lock()
	col.err = nil
	col.mu.Unlock()
	c.advance(fastEvery)
	p.Step(context.Background())
	require.Equal(t, PhaseConfirm, p.State().Phase)
}
