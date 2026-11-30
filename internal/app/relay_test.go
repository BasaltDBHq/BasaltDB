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

// The engine's relay source gives no relay without a grant, and the stored
// grant, signed by the engine's key, once one is adopted.
func TestRelaySource(t *testing.T) {
	t.Parallel()
	keys, err := channel.GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	g := handoff.NewRelayGrants(handoff.RelayGrantOptions{
		File: handofffiles.GrantFile{Dir: t.TempDir()}, EngineID: keys.EngineID(), Now: time.Now, Log: slog.New(slog.DiscardHandler),
	})
	src := relaySource(g, keys, "")
	require.Nil(t, src(context.Background()))

	token := relaygranttest.Token(t, relaygranttest.For(keys.EngineID(), relayCaseHost, relayCasePort))
	require.NoError(t, g.Adopt(token, setupcode.Address{Host: relayCaseHost, Port: relayCasePort}))
	r := src(context.Background())
	require.NotNil(t, r)
	require.Equal(t, token, r.Token)
	require.NotNil(t, r.Observe)
}

func TestRelayOutcome(t *testing.T) {
	t.Parallel()
	require.Equal(t, handoff.RelayOutcome{Connected: true}, relayOutcome(nil))
	require.Equal(t, handoff.RelayOutcome{Close: "BYTE_LIMIT"}, relayOutcome(fmt.Errorf("dial: %w", &pgdial.RelayClosedError{Code: 4103})))
	require.Equal(t, handoff.RelayOutcome{}, relayOutcome(errors.New("the database relay does not answer")))
}
