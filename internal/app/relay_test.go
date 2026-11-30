package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/channel"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant/relaygranttest"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
	"github.com/basaltdbhq/basaltdb/internal/handoff"
	"github.com/basaltdbhq/basaltdb/internal/handoff/out/handofffiles"
	"github.com/basaltdbhq/basaltdb/internal/platform/postgres/pgdial"
)

// The engine's relay source gives no relay without a grant, and for each
// connection the grant of the agent whose database it dials: a second
// agent on the relay does not replace the first one's grant.
func TestRelaySource(t *testing.T) {
	t.Parallel()
	keys, err := channel.GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	dir := t.TempDir()
	set := handoff.NewRelayGrantSet([]string{"bot", "other_bot"}, func(agent string) *handoff.RelayGrants {
		return handoff.NewRelayGrants(handoff.RelayGrantOptions{
			File: handofffiles.GrantFile{Dir: dir, Agent: agent}, EngineID: keys.EngineID(), Now: time.Now, Log: slog.New(slog.DiscardHandler),
		})
	})
	src := relaySource(set, keys, "")
	require.Nil(t, src(context.Background(), relayCaseHost, relayCasePort))

	const otherHost = "db.abcdefghijklmnopqrst.supabase.co"
	first := relaygranttest.Token(t, relaygranttest.For(keys.EngineID(), relayCaseHost, relayCasePort))
	second := relaygranttest.Token(t, relaygranttest.For(keys.EngineID(), otherHost, 5432))
	require.NoError(t, set.Agent("bot").Adopt(first, setupcode.Address{Host: relayCaseHost, Port: relayCasePort}))
	require.NoError(t, set.Agent("other_bot").Adopt(second, setupcode.Address{Host: otherHost, Port: 5432}))

	r := src(context.Background(), relayCaseHost, relayCasePort)
	require.NotNil(t, r)
	require.Equal(t, first, r.Token)
	require.NotNil(t, r.Observe)
	require.Equal(t, second, src(context.Background(), otherHost, 5432).Token)
	require.Nil(t, src(context.Background(), relayCaseHost, 5432), "no grant names that port: direct")
	require.Nil(t, set.Agent("missing"))
}

func TestRelayOutcome(t *testing.T) {
	t.Parallel()
	require.Equal(t, handoff.RelayOutcome{Connected: true}, relayOutcome(nil))
	require.Equal(t, handoff.RelayOutcome{Close: "BYTE_LIMIT"}, relayOutcome(fmt.Errorf("dial: %w", &pgdial.RelayClosedError{Code: 4103})))
	require.Equal(t, handoff.RelayOutcome{}, relayOutcome(errors.New("the database relay does not answer")))
}
