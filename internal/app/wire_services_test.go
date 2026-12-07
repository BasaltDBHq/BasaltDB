package app

import (
	"context"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/channel"
	"github.com/basaltdbhq/basaltdb/internal/handoff"
	"github.com/basaltdbhq/basaltdb/internal/lib/sysdns"
	"github.com/basaltdbhq/basaltdb/internal/setup"
)

// The connect probe is wired with the reader of a refused login's server
// message, so Supabase's pooler not knowing the role counts as a refusal
// there as in basalt init --remote.
func TestWireHandoffReadsTheServerMessage(t *testing.T) {
	t.Parallel()
	o := wireHandoff(handoffOptions{})
	require.NotNil(t, o.Prober.Errors)
	noTenant := fmt.Errorf("failed to connect: %w", &pgconn.PgError{Code: setup.SQLStateInternal, Message: setup.SupavisorNoTenant})
	require.True(t, setup.LoginRefused(o.Prober.Errors, noTenant))
	require.True(t, setup.LoginProves(o.Prober.Errors, "verify-full", false, noTenant))
}

// The connect probe is wired with the system's DNS and the chain read: the
// handoff service reaches the network only through them.
func TestWireHandoffFillsTheNetwork(t *testing.T) {
	t.Parallel()
	o := wireHandoff(handoffOptions{})
	require.Equal(t, sysdns.Resolver{}, o.Prober.Resolver)
	require.NotNil(t, o.Prober.ReadChain)
}

// The engine's setup finisher is built with the same reader, so the
// pooler not knowing the role is a setup not run yet there too.
func TestAgentFinisherReadsTheServerMessage(t *testing.T) {
	t.Parallel()
	f := agentFinisher("/etc/basalt/engine.json", "bot", "/etc/basalt/bot.url", nil,
		handoff.LoginTarget{}, noPassword{}, func() {}, nil, nil, slog.New(slog.DiscardHandler))
	require.NotNil(t, f.Errors)
	noTenant := fmt.Errorf("failed to connect: %w", &pgconn.PgError{Code: setup.SQLStateInternal, Message: setup.SupavisorNoTenant})
	require.True(t, setup.LoginRefused(f.Errors, noTenant))
}

type noPassword struct{}

func (noPassword) Set(string) {}

// The connect probe always has a probe guard, and a guard the caller made
// (one per process, kept across reloads) is the one it keeps.
func TestWireHandoffKeepsTheProbeGuard(t *testing.T) {
	t.Parallel()
	require.NotNil(t, wireHandoff(handoffOptions{}).Prober.Guard)
	guard := handoff.NewProbeGuard()
	o := handoffOptions{}
	o.Prober.Guard = guard
	for range 2 { // a reload wires the same options again
		o = wireHandoff(o)
		require.Same(t, guard, o.Prober.Guard)
	}
}

// The shared schedule of the collect and link calls is the caller's, kept
// across reloads: a RATE_LIMITED wait the last run was told holds the next
// run's calls back too.
func TestWireHandoffKeepsTheSchedule(t *testing.T) {
	t.Parallel()
	require.NotNil(t, wireHandoff(handoffOptions{}).Schedule)
	require.NotSame(t, wireHandoff(handoffOptions{}).Schedule, wireHandoff(handoffOptions{}).Schedule, "nil gives each run its own")
	keys, err := channel.GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	schedule := handoff.NewSchedule(handoff.ScheduleGap, time.Now)
	o := handoffOptions{Schedule: schedule, ServiceURL: "http://127.0.0.1:1"}
	wireHandoff(o).Schedule.Limited(time.Hour) // the run before the reload
	for range 2 {                              // a reload wires the same options again
		o = wireHandoff(o)
		require.Same(t, schedule, o.Schedule)
		var rl *handoff.RateLimitedError
		_, err := agentEnv{handoff: o, keys: keys}.collectClient().Collect(handoff.AtOnce(context.Background()), "0193a4c2-7d1e-7c3a-9f00-0000000000e8", "a1b2 c3d4 e5f6 0718 293a")
		require.ErrorAs(t, err, &rl, "no call while the wait holds")
		require.Greater(t, rl.After, 50*time.Minute)
	}
}
