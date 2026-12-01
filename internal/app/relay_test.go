package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/channel"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant/relaygranttest"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
	"github.com/basaltdbhq/basaltdb/internal/handoff"
	"github.com/basaltdbhq/basaltdb/internal/handoff/out/handofffiles"
	"github.com/basaltdbhq/basaltdb/internal/platform/postgres/pgdial"
)

// Each agent's connections use only its own grant. Two agents on the same
// database host and port (two roles on one Supabase project): the one with
// no grant goes direct and never presents the other's grant or counts
// against its connections, and dropping one agent's grant leaves the
// other's.
func TestAgentRelayUsesOnlyTheAgentsOwnGrant(t *testing.T) {
	t.Parallel()
	keys, err := channel.GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	dir := t.TempDir()
	env := agentEnv{keys: keys, cfg: config.Config{}}
	env.grants = handoff.NewRelayGrantSet([]string{"bot", "other_bot"}, func(agent string) *handoff.RelayGrants {
		return handoff.NewRelayGrants(handoff.RelayGrantOptions{
			File: handofffiles.GrantFile{Dir: dir, Agent: agent}, EngineID: keys.EngineID(), Agent: agent, Now: time.Now, Log: slog.New(slog.DiscardHandler),
		})
	})
	addr := setupcode.Address{Host: relayCaseHost, Port: relayCasePort}
	ctx := context.Background()
	require.Nil(t, env.agentRelay("bot")(ctx), "no grant: direct")

	first := relaygranttest.Token(t, relaygranttest.For(keys.EngineID(), relayCaseHost, relayCasePort))
	require.NoError(t, env.grants.Agent("bot").Adopt(first, addr))
	r := env.agentRelay("bot")(ctx)
	require.NotNil(t, r)
	require.Equal(t, first, r.Token)
	require.NotNil(t, r.Observe)
	require.Nil(t, env.agentRelay("other_bot")(ctx), "the other agent on the same host and port goes direct")

	// A grant for the first agent is not adopted for the other.
	require.ErrorIs(t, env.grants.Agent("other_bot").Adopt(first, addr), handoff.ErrGrantNotOurs)
	c := relaygranttest.For(keys.EngineID(), relayCaseHost, relayCasePort)
	c.Agent = "other_bot"
	second := relaygranttest.Token(t, c)
	require.NoError(t, env.grants.Agent("other_bot").Adopt(second, addr))
	require.Equal(t, second, env.agentRelay("other_bot")(ctx).Token)
	require.NoError(t, env.grants.Agent("other_bot").DropFor(addr))
	require.Nil(t, env.agentRelay("other_bot")(ctx), "its grant dropped: direct, not the first agent's")
	require.Equal(t, first, env.agentRelay("bot")(ctx).Token, "the first agent keeps its own")

	// A dial of one agent is seen in its own status only.
	env.agentRelay("bot")(ctx).Observe(&pgdial.RelayClosedError{Code: 4103})
	require.Equal(t, handoff.RelayUnreachable, env.grants.Agent("bot").For(relayCaseHost, relayCasePort).Status().State)
	require.Nil(t, env.grants.Agent("other_bot").For(relayCaseHost, relayCasePort).Status())

	require.Nil(t, env.agentRelay("missing"), "an agent the set does not hold: direct")
	require.Nil(t, agentEnv{}.agentRelay("bot"), "no grants: direct")
}

// A reload builds the grants again from engine.json as it is then, so an
// agent added since the start (a new connect-only agent) has its own.
func TestOpenRelayGrantsCoversEveryAgent(t *testing.T) {
	t.Parallel()
	keys, err := channel.GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	log := slog.New(slog.DiscardHandler)
	set := openRelayGrants(config.Config{Agents: []config.Agent{{Name: "bot"}}}, t.TempDir(), keys, false, log)
	require.NotNil(t, set.Agent("bot"))
	require.Nil(t, set.Agent("new_bot"))
	set = openRelayGrants(config.Config{Agents: []config.Agent{{Name: "bot"}, {Name: "new_bot"}}}, t.TempDir(), keys, false, log)
	require.NotNil(t, set.Agent("new_bot"))
	require.Nil(t, openRelayGrants(config.Config{Agents: []config.Agent{{Name: "bot"}}}, t.TempDir(), nil, false, log), "no key: no relay")
	require.Nil(t, openRelayGrants(config.Config{Agents: []config.Agent{{Name: "bot"}}}, t.TempDir(), keys, true, log), "as root: no relay")
}

func TestRelayOutcome(t *testing.T) {
	t.Parallel()
	require.Equal(t, handoff.RelayOutcome{Connected: true}, relayOutcome(nil))
	require.Equal(t, handoff.RelayOutcome{Close: "BYTE_LIMIT"}, relayOutcome(fmt.Errorf("dial: %w", &pgdial.RelayClosedError{Code: 4103})))
	require.Equal(t, handoff.RelayOutcome{}, relayOutcome(errors.New("the database relay does not answer")))
}

// A relay probe's errors reach the handoff as it reads them: the address
// with a close that could not reach the database, a host the relay path
// does not carry as a refused address, and anything else as it is.
func TestRelayProbeError(t *testing.T) {
	t.Parallel()
	require.Equal(t, handoff.RelayOutcome{Close: "DATABASE_UNREACHABLE", Address: "203.0.113.7:5432", Reach: "NO_ROUTE"},
		relayOutcome(&pgdial.RelayClosedError{Code: 4105, Reason: "DATABASE_UNREACHABLE 203.0.113.7:5432"}))
	require.NoError(t, relayProbeError(nil))
	var rd *handoff.RelayDatabaseError
	require.ErrorAs(t, relayProbeError(fmt.Errorf("tls: %w", &pgdial.RelayClosedError{Code: 4105, Reason: "DATABASE_UNREACHABLE 203.0.113.7:5432"})), &rd)
	require.Equal(t, "203.0.113.7:5432", rd.Address)
	r, ok := handoff.ReachOf(relayProbeError(&pgdial.RelayClosedError{Code: 4105}))
	require.True(t, ok)
	require.Equal(t, handoff.ReasonNoRoute, r.Reason, "a reach report says NO_ROUTE")
	r, ok = handoff.ReachOf(relayProbeError(&pgdial.RelayClosedError{Code: 4107, Reason: "ADDRESS_REFUSED"}))
	require.True(t, ok)
	require.Equal(t, handoff.ReasonAddressRefused, r.Reason)
	require.Equal(t, handoff.RelayOutcome{Close: "ADDRESS_REFUSED", Reach: "ADDRESS_REFUSED"}, relayOutcome(&pgdial.RelayClosedError{Code: 4107}))
	for _, err := range []error{pgdial.ErrRelayHost, pgdial.ErrRelayNotVerifyFull, pgdial.ErrRelayGrantProtocol, &pgdial.RelayClosedError{Code: 4107}} {
		require.ErrorIs(t, relayProbeError(err), setupcode.ErrAddressInvalid, err.Error())
	}
	other := &pgdial.RelayClosedError{Code: 4106}
	require.Same(t, error(other), relayProbeError(other))
}
