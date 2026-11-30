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

// openRelayGrants reads each agent's database relay grant from the
// engine's state directory and routes every connection the engine opens
// on an agent's credential through one hook (pgdial.SetRelay): a
// connection to the host and port an agent's grant names goes through the
// relay with that grant, any other directly. nil, and no relay, when the
// engine's key file is refused or the engine runs as root (it collects
// nothing then). The grants are renewed by Run; this build has no renewal
// call yet, so a grant runs out after its day and status says why.
func openRelayGrants(cfg config.Config, stateDir string, keys handoff.Signer, asRoot bool, log *slog.Logger) *handoff.RelayGrantSet {
	if keys == nil || asRoot {
		pgdial.SetRelay(nil)
		return nil
	}
	engineID := channel.EngineIDOf(keys.PublicKeySPKI())
	agents := make([]string, 0, len(cfg.Agents))
	for _, a := range cfg.Agents {
		agents = append(agents, a.Name)
	}
	set := handoff.NewRelayGrantSet(agents, func(agent string) *handoff.RelayGrants {
		return handoff.NewRelayGrants(handoff.RelayGrantOptions{
			File: handofffiles.GrantFile{Dir: stateDir, Agent: agent}, EngineID: engineID,
			Now: time.Now, Log: log.With("component", "db-relay", "agent", agent),
		})
	})
	pgdial.SetRelay(relaySource(set, keys, cfg.RelayURL))
	return set
}

// relaySource is the relay for each new connection: the grant of the agent
// whose database the connection's host and port are, renewed first when
// it is past half its life, or none.
func relaySource(set *handoff.RelayGrantSet, keys channel.Signer, url string) func(context.Context, string, int) *pgdial.Relay {
	return func(ctx context.Context, host string, port int) *pgdial.Relay {
		g := set.For(host, port)
		if g == nil {
			return nil
		}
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
