package app

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/channel"
	"github.com/basaltdbhq/basaltdb/internal/handoff"
	"github.com/basaltdbhq/basaltdb/internal/handoff/out/handofffiles"
	"github.com/basaltdbhq/basaltdb/internal/platform/postgres/pgdial"
)

// openRelayGrants reads each agent's database relay grant from the
// engine's state directory, one per agent of cfg. nil when the engine's
// key file is refused or the engine runs as root (it collects nothing
// then). The grants are renewed by Run; this build has no renewal call
// yet, so a grant runs out after its day and status says why. Each agent's
// connections use only its own grant (agentRelay).
func openRelayGrants(cfg config.Config, stateDir string, keys handoff.Signer, asRoot bool, log *slog.Logger) *handoff.RelayGrantSet {
	if keys == nil || asRoot {
		return nil
	}
	engineID := channel.EngineIDOf(keys.PublicKeySPKI())
	agents := make([]string, 0, len(cfg.Agents))
	for _, a := range cfg.Agents {
		agents = append(agents, a.Name)
	}
	return handoff.NewRelayGrantSet(agents, func(agent string) *handoff.RelayGrants {
		return handoff.NewRelayGrants(handoff.RelayGrantOptions{
			File: handofffiles.GrantFile{Dir: stateDir, Agent: agent}, EngineID: engineID, Agent: agent,
			Now: time.Now, Log: log.With("component", "db-relay", "agent", agent),
		})
	})
}

// agentRelay is agent's relay for its pool and its single connections:
// its own grant, renewed first when it is past half its life, and nothing
// when it has none. nil (always direct) when the engine has no grants.
func (env agentEnv) agentRelay(agent string) pgdial.RelaySource {
	g := env.grants.Agent(agent)
	if g == nil || env.keys == nil {
		return nil
	}
	return relaySource(g, env.keys, env.cfg.RelayURL, env.reserves.of(agent))
}

// relaySource is the relay of g's agent for a new connection.
func relaySource(g *handoff.RelayGrants, keys channel.Signer, url string, reserve *pgdial.Reserve) pgdial.RelaySource {
	return func(ctx context.Context) *pgdial.Relay {
		token := g.Token(ctx)
		if token == "" {
			return nil
		}
		r := pgdial.NewRelay(token, keys, url)
		r.Reserve = reserve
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

// reserveSet is a run's spare relay connections, one per agent name.
type reserveSet struct {
	mu sync.Mutex
	m  map[string]*pgdial.Reserve
}

// of is agent's spare relay connection, shared by every source made for it
// in the run. A nil set gives each caller its own.
func (s *reserveSet) of(agent string) *pgdial.Reserve {
	if s == nil {
		return pgdial.NewReserve()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]*pgdial.Reserve{}
	}
	r, ok := s.m[agent]
	if !ok {
		r = pgdial.NewReserve()
		s.m[agent] = r
	}
	return r
}
