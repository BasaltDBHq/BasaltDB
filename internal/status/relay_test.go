package status

import (
	"context"
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
)

// fakeRelay is a RelayReporter with a fixed state and, when code is set,
// one problem.
type fakeRelay struct {
	st      guidance.RelayStatus
	code    string
	stopped error
}

func (f fakeRelay) Status() *guidance.RelayStatus { st := f.st; return &st }

func (f fakeRelay) Stopped() error { return f.stopped }

func (f fakeRelay) AddProblem(ps *guidance.Problems) bool {
	if f.code == "" {
		return false
	}
	ps.Add(f.code, "the relay's own reason", func(b *guidance.Steps) string {
		b.AskPerson("Tell the person.")
		b.EndTurn("End your turn.")
		return "The relay's own reason."
	})
	return true
}

// A database reached through the relay shows relay in status, and when the
// relay says why the database cannot be reached, its problem replaces the
// generic DATABASE_UNREACHABLE.
func TestStatusRelay(t *testing.T) {
	t.Parallel()
	down := &fakeProbe{err: errors.New("dial: the database relay does not answer")}
	ok, err := newService(func(s *settings) {
		s.deps.Relay = fakeRelay{st: guidance.RelayStatus{State: "CONNECTED", Region: "EU", GrantExpiresAt: "2026-11-13T10:00:00Z"}}
	}).Status(context.Background())
	require.NoError(t, err)
	require.Equal(t, &guidance.RelayStatus{State: "CONNECTED", Region: "EU", GrantExpiresAt: "2026-11-13T10:00:00Z"}, ok.Relay)

	r, err := newService(func(s *settings) {
		s.deps.Probe = down
		s.deps.Relay = fakeRelay{st: guidance.RelayStatus{State: "UNREACHABLE"}, code: "RELAY_PLAN_LIMIT"}
	}).Status(context.Background())
	require.NoError(t, err)
	findProblem(t, r, "RELAY_PLAN_LIMIT")
	for _, p := range r.Problems {
		require.NotEqual(t, "DATABASE_UNREACHABLE", p.Code)
	}

	r, err = newService(func(s *settings) { s.deps.Probe = down }).Status(context.Background())
	require.NoError(t, err)
	require.Nil(t, r.Relay)
	findProblem(t, r, "DATABASE_UNREACHABLE")
}

// Once the agent's remote access ended, every tool but status is refused
// with the relay's error (UNAVAILABLE reason ACCESS_REVOKED), before the
// guard is read; status still answers, with the relay's problem in place of
// DATABASE_UNREACHABLE.
func TestAdmitRefusesAnAgentWhoseAccessEnded(t *testing.T) {
	t.Parallel()
	stopped := &toolresult.ToolError{Code: guidance.CodeUnavailable, Reason: guidance.ReasonAccessRevoked, Message: "the access ended"}
	probe := &fakeProbe{err: stopped}
	sc := newService(func(s *settings) {
		s.deps.Probe = probe
		s.deps.Relay = fakeRelay{code: "ACCESS_REVOKED", stopped: stopped}
	})
	require.Same(t, error(stopped), sc.Admit(context.Background()))
	r, err := sc.Status(context.Background())
	require.NoError(t, err)
	findProblem(t, r, "ACCESS_REVOKED")
	for _, p := range r.Problems {
		require.NotEqual(t, "DATABASE_UNREACHABLE", p.Code)
	}

	served := newService(func(s *settings) { s.deps.Relay = fakeRelay{} })
	require.NoError(t, served.Admit(context.Background()))
}
