package app

import (
	"context"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/guardmodel"
	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant/relaygranttest"
	"github.com/basaltdbhq/basaltdb/internal/handoff"
	"github.com/basaltdbhq/basaltdb/internal/handoff/out/handofffiles"
	"github.com/basaltdbhq/basaltdb/internal/platform/osservice"
)

// relayCaseHost and relayCasePort are the database a relay case's grant
// names.
const (
	relayCaseHost = "aws-0-eu-west-1.pooler.supabase.com"
	relayCasePort = 6543
)

// renewWith answers every renewal with err.
type renewWith struct{ err error }

func (r renewWith) Renew(context.Context, string) (string, error) { return "", r.err }

// relayStatusOf is status for an agent whose database the engine reaches
// through the relay: a grant issued 12 hours before statusNow, renewed
// once with renewer, then the dial outcome seen.
func relayStatusOf(operatedBy string, renewer handoff.GrantRenewer, seen *handoff.RelayOutcome) func(t *testing.T) guidance.StatusReport {
	return func(t *testing.T) guidance.StatusReport {
		t.Helper()
		c := relaygranttest.For(testEngineID, relayCaseHost, relayCasePort)
		c.Iat, c.Exp = statusNow.Add(-12*time.Hour).Unix(), statusNow.Add(12*time.Hour).Unix()
		file := handofffiles.GrantFile{Dir: t.TempDir(), Agent: "bot"}
		require.NoError(t, file.Save(relaygrant.Stored{Token: relaygranttest.Token(t, c)}))
		g := handoff.NewRelayGrants(handoff.RelayGrantOptions{
			File: file, Renewer: renewer, EngineID: testEngineID, Agent: "bot", Now: func() time.Time { return statusNow }, Log: slog.New(slog.DiscardHandler),
		})
		g.Step(context.Background())
		if seen != nil {
			g.Observe(*seen)
		}
		d := deps()
		d.Status.OperatedBy = operatedBy
		d.Status.Probe = &fakeProbe{st: guardAt(guardmodel.GuardOK, nil, nil)}
		setApprovals(&d, keys{n: 1})
		d.Core.Now = func() time.Time { return statusNow }
		d.Status.Relay = g.For(relayCaseHost, relayCasePort)
		cmds, err := newCommands("bot", "", "linux", osservice.Manager())
		require.NoError(t, err)
		d.Core.Commands = cmds
		r, err := NewService(d).status.Status(context.Background())
		require.NoError(t, err)
		require.NotNil(t, r.Relay)
		return r
	}
}

// relayStatusCases are the database relay's status problems.
func relayStatusCases(operatedBy string) map[string]statusCase {
	return map[string]statusCase{
		handoff.ProblemRelayGrantRevoked: {state: guardmodel.GuardOK, report: relayStatusOf(operatedBy, renewWith{handoff.ErrGrantRevoked}, nil)},
		handoff.ProblemRelayPlanLimit:    {state: guardmodel.GuardOK, report: relayStatusOf(operatedBy, renewWith{handoff.ErrGrantPlan}, nil)},
		handoff.ProblemRelayByteLimit: {state: guardmodel.GuardOK, report: relayStatusOf(operatedBy, nil,
			&handoff.RelayOutcome{Close: handoff.RelayCloseByteLimit})},
		handoff.ProblemRelayDatabaseUnreachable: {state: guardmodel.GuardOK, report: relayStatusOf(operatedBy, nil,
			&handoff.RelayOutcome{Close: handoff.RelayCloseUnreachable, Address: "203.0.113.7:5432", Reach: handoff.ReasonNoRoute})},
		handoff.ProblemAccessRevoked:  {state: guardmodel.GuardOK, report: directStatusOf(operatedBy, renewWith{handoff.ErrGrantRevoked})},
		handoff.ProblemAccessUnlinked: {state: guardmodel.GuardOK, report: directStatusOf(operatedBy, renewWith{handoff.ErrGrantInvalid})},
	}
}

// directStatusOf is status for an agent whose direct access's grant,
// issued 12 hours before statusNow, was renewed once with renewer. A
// direct grant never gives status.relay.
func directStatusOf(operatedBy string, renewer handoff.GrantRenewer) func(t *testing.T) guidance.StatusReport {
	return func(t *testing.T) guidance.StatusReport {
		t.Helper()
		c := relaygranttest.Direct(testEngineID, relayCaseHost, relayCasePort)
		c.Iat, c.Exp = statusNow.Add(-12*time.Hour).Unix(), statusNow.Add(12*time.Hour).Unix()
		file := handofffiles.GrantFile{Dir: t.TempDir(), Agent: "bot"}
		require.NoError(t, file.Save(relaygrant.Stored{Token: relaygranttest.Token(t, c)}))
		g := handoff.NewRelayGrants(handoff.RelayGrantOptions{
			File: file, Renewer: renewer, EngineID: testEngineID, Agent: "bot", Now: func() time.Time { return statusNow }, Log: slog.New(slog.DiscardHandler),
		})
		g.Step(context.Background())
		d := deps()
		d.Status.OperatedBy = operatedBy
		d.Status.Probe = &fakeProbe{st: guardAt(guardmodel.GuardOK, nil, nil)}
		setApprovals(&d, keys{n: 1})
		d.Core.Now = func() time.Time { return statusNow }
		d.Status.Relay = g.For(relayCaseHost, relayCasePort)
		cmds, err := newCommands("bot", "", "linux", osservice.Manager())
		require.NoError(t, err)
		d.Core.Commands = cmds
		r, err := NewService(d).status.Status(context.Background())
		require.NoError(t, err)
		require.Nil(t, r.Relay, "a direct grant never gives status.relay")
		return r
	}
}

// Once a direct agent's access ended, every tool but status answers
// UNAVAILABLE reason ACCESS_REVOKED, with its steps and the person's
// message, and status still answers.
func TestADirectAgentWhoseAccessEndedAnswersOnlyStatus(t *testing.T) {
	t.Parallel()
	c := relaygranttest.Direct(testEngineID, relayCaseHost, relayCasePort)
	c.Iat, c.Exp = statusNow.Add(-12*time.Hour).Unix(), statusNow.Add(12*time.Hour).Unix()
	file := handofffiles.GrantFile{Dir: t.TempDir(), Agent: "bot"}
	require.NoError(t, file.Save(relaygrant.Stored{Token: relaygranttest.Token(t, c), Refused: handoff.RefusedAccountDeleted}))
	g := handoff.NewRelayGrants(handoff.RelayGrantOptions{
		File: file, EngineID: testEngineID, Agent: "bot", Now: func() time.Time { return statusNow }, Log: slog.New(slog.DiscardHandler),
	})
	d := deps()
	d.Status.OperatedBy = "AGENT"
	d.Status.Probe = &fakeProbe{st: guardAt(guardmodel.GuardOK, nil, nil)}
	setApprovals(&d, keys{n: 1})
	d.Status.Relay = g.For(relayCaseHost, relayCasePort)
	cmds, err := newCommands("bot", "", "linux", osservice.Manager())
	require.NoError(t, err)
	d.Core.Commands = cmds
	s := NewService(d)
	err = s.status.Admit(context.Background())
	te := s.Failure("query", map[string]any{"sql": "SELECT 1"}, err)
	require.Equal(t, guidance.CodeUnavailable, te.Code)
	require.Equal(t, guidance.ReasonAccessRevoked, te.Reason)
	require.Contains(t, te.PersonMessage, "account was deleted")
	require.NotEmpty(t, te.NextSteps)
	r, err := s.status.Status(context.Background())
	require.NoError(t, err)
	require.Contains(t, findProblem(t, r, handoff.ProblemAccessRevoked).PersonMessage, "account was deleted")
}

// status.relay names the grant's region and expiry; a refused renewal
// makes it UNREACHABLE.
func TestStatusRelayState(t *testing.T) {
	t.Parallel()
	r := relayStatusOf("", nil, &handoff.RelayOutcome{Connected: true})(t)
	require.Equal(t, &guidance.RelayStatus{State: handoff.RelayConnected, Region: "US", GrantExpiresAt: statusNow.Add(12 * time.Hour).Format(time.RFC3339)}, r.Relay)
	r = relayStatusOf("", renewWith{handoff.ErrAccountDeleted}, nil)(t)
	require.Equal(t, handoff.RelayUnreachable, r.Relay.State)
	require.Contains(t, findProblem(t, r, handoff.ProblemRelayGrantRevoked).PersonMessage, "account was deleted")
}
