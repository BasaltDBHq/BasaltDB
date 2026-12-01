package handoff

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
)

// unreachableProblem is the problem a connect-only state with the given
// hint reports when the bot cannot reach the database.
func unreachableProblem(t *testing.T, hint string) guidance.Problem {
	t.Helper()
	st := State{
		Setup: fixtureSetup(), Phase: PhaseWaiting, Problem: ProblemUnreachable,
		Database:     &setupcode.Address{Host: "db.example.com", Port: 5432, Database: "app", Tenant: "t1"},
		DatabaseName: "the database", UnreachableHint: hint,
	}
	ps := guidance.Problems{}
	ConnectOnlyProblems(st, &ps, fixtureMade)
	list, err := ps.Sorted()
	require.NoError(t, err)
	for _, p := range list {
		if p.Code == problemUnreachableFromBot {
			return p
		}
	}
	require.FailNow(t, "no unreachable problem", "%v", codes(list))
	return guidance.Problem{}
}

// The fix the person reads comes from the tenant's provider; a provider
// with no advice gets the generic one, whatever the tenant, and handoff
// names no provider.
func TestUnreachableFromBotHintComesFromTheProvider(t *testing.T) {
	t.Parallel()
	generic := "To fix it, allow the agent's machine in your database's firewall, or run the same link again with a connection string the agent's machine can reach, then tell the agent."
	// The tenant alone no longer triggers a hint: only its provider does.
	none := unreachableProblem(t, "")
	require.Contains(t, none.PersonMessage, generic)
	require.NotContains(t, none.PersonMessage, "Supabase")
	hinted := unreachableProblem(t, "use the Acme pool string instead")
	require.Contains(t, hinted.PersonMessage, "To fix it, use the Acme pool string instead, then tell the agent.")
}
