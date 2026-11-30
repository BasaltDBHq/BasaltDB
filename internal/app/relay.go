package app

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/channel"
	"github.com/basaltdbhq/basaltdb/internal/handoff"
	"github.com/basaltdbhq/basaltdb/internal/handoff/out/handofffiles"
	"github.com/basaltdbhq/basaltdb/internal/platform/postgres/pgdial"
)

// openRelayGrants reads the engine's database relay grant from its state
// directory and routes every connection the engine opens on an agent's
// credential through one hook (pgdial.SetRelay): a connection to the host
// and port the grant names goes through the relay, any other directly.
// nil, and no relay, when the engine's key file is refused or the engine
// runs as root (it collects nothing then). The grant is renewed by Run;
// this build has no renewal call yet, so it runs out after its day and
// status says why.
func openRelayGrants(cfg config.Config, stateDir string, keys handoff.Signer, asRoot bool, log *slog.Logger) *handoff.RelayGrants {
	if keys == nil || asRoot {
		pgdial.SetRelay(nil)
		return nil
	}
	g := handoff.NewRelayGrants(handoff.RelayGrantOptions{
		File: handofffiles.GrantFile{Dir: stateDir}, EngineID: channel.EngineIDOf(keys.PublicKeySPKI()),
		Now: time.Now, Log: log.With("component", "db-relay"),
	})
	pgdial.SetRelay(relaySource(g, keys, cfg.RelayURL))
	return g
}

// relaySource is the relay for each new connection: the current grant,
// renewed first when it is past half its life, or none.
func relaySource(g *handoff.RelayGrants, keys channel.Signer, url string) func(context.Context) *pgdial.Relay {
	return func(ctx context.Context) *pgdial.Relay {
		token := g.Token(ctx)
		if token == "" {
			return nil
		}
		r := pgdial.NewRelay(token, keys, url)
		r.Observe = func(err error) { g.Observe(relayOutcome(err)) }
		return r
	}
}

// relayOutcome is how a dial through the relay ended, as status reads it.
func relayOutcome(err error) handoff.RelayOutcome {
	if err == nil {
		return handoff.RelayOutcome{Connected: true}
	}
	var closed *pgdial.RelayClosedError
	if errors.As(err, &closed) {
		return handoff.RelayOutcome{Close: closed.Name()}
	}
	return handoff.RelayOutcome{}
}
