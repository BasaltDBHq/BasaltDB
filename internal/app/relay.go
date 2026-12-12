package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/channel"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
	"github.com/basaltdbhq/basaltdb/internal/handoff"
	"github.com/basaltdbhq/basaltdb/internal/handoff/out/handofffiles"
	"github.com/basaltdbhq/basaltdb/internal/platform/postgres/pgdial"
)

// openRelayGrants reads each agent's database relay grant from the
// engine's state directory, one per agent of cfg. nil when the engine's
// key file is refused or the engine runs as strict root (root on a
// computer that is not a recognized bot computer: it collects nothing
// then), and on a person-operated engine, which never collects, renews or
// keeps a grant and never reads a grant file it finds (CONTRACT.md,
// Accounts on the connect service, A grant for a direct access). The grants are renewed by Run with the connect service's
// RenewRelayGrant through renewer (handoff.Client; nil renews nothing).
// Each agent's connections use only its own grant (agentRelay).
//
// webOnly is the web-only check that picks a relay grant's path (nil: the
// relay, always).
func openRelayGrants(cfg config.Config, stateDir string, keys handoff.Signer, strictRoot bool, renewer handoff.GrantRenewer, webOnly func(context.Context, string) (bool, bool), reloaded bool, log *slog.Logger) *handoff.RelayGrantSet {
	if keys == nil || strictRoot || !cfg.AgentOperated() {
		return nil
	}
	engineID := channel.EngineIDOf(keys.PublicKeySPKI())
	agents := make([]string, 0, len(cfg.Agents))
	for _, a := range cfg.Agents {
		agents = append(agents, a.Name)
	}
	return handoff.NewRelayGrantSet(agents, func(agent string) *handoff.RelayGrants {
		return handoff.NewRelayGrants(handoff.RelayGrantOptions{
			File: handofffiles.GrantFile{Dir: stateDir, Agent: agent}, Renewer: renewer, EngineID: engineID, Agent: agent,
			Now: time.Now, Log: log.With("component", "db-relay", "agent", agent), WebOnly: webOnly, Reloaded: reloaded,
		})
	})
}

// agentRelay is agent's relay for its pool and its single connections:
// its own grant, renewed first when it is past half its life, and nothing
// when it has none. nil (always direct) when the engine has no grants.
// Once the agent's access ended, every connection fails before it dials
// (handoff.RelayGrants.DialRefusal).
func (env agentEnv) agentRelay(agent string) pgdial.RelaySource {
	return env.agentRelayFor(agent, false)
}

// exemptLoginRelay is agentRelay for the logins an ended access does not
// stop on the direct path, because setting the agent up again or removing
// it needs them: the finisher's login that looks for a new setup, and the
// removal hand-off's login that confirms the agent's role is gone.
func (env agentEnv) exemptLoginRelay(agent string) pgdial.RelaySource {
	return env.agentRelayFor(agent, true)
}

func (env agentEnv) agentRelayFor(agent string, exempt bool) pgdial.RelaySource {
	g := env.grants.Agent(agent)
	if g == nil || env.keys == nil {
		return nil
	}
	reserve, logins := env.reserves.of(agent)
	return relaySource(g, env.keys, env.cfg.RelayURL, reserve, logins, exempt)
}

// relaySource is the relay of g's agent for a new connection; exempt is a
// login that sets the agent up again or removes it. It only reads the
// path the renewal loop decided: no dial waits on the web-only check.
func relaySource(g *handoff.RelayGrants, keys channel.Signer, url string, reserve *pgdial.Reserve, logins *pgdial.LoginGate, exempt bool) pgdial.RelaySource {
	return func(ctx context.Context) *pgdial.Relay {
		token, expires := g.TokenAndExpiry(ctx)
		if token == "" {
			return nil
		}
		r := pgdial.NewRelay(token, keys, url)
		r.Reserve, r.Logins, r.Expires = reserve, logins, expires
		// The path and the refusal are read together: a change of path
		// between two reads never pairs one path with the other's refusal.
		r.Direct, r.Refused = g.Dial(exempt)
		r.Observe = func(err error) { g.Observe(relayOutcome(err)) }
		return r
	}
}

// relayReach is agent's reach probe through its database relay
// (handoff.Prober.Relay): the TLS handshake alone, with the relay path's
// refusals as the handoff reads them. nil when the engine has no grants.
func (env agentEnv) relayReach(agent string) handoff.RelayReach {
	relay := env.agentRelay(agent)
	if relay == nil {
		return nil
	}
	return func(ctx context.Context, host string, port int) (bool, error) {
		binding, err := pgdial.RelayHandshake(ctx, relay, host, port)
		return binding, relayProbeError(err)
	}
}

// relayProbeError is a relay probe's error as the handoff reads it: a host
// or setup the relay path does not carry, or one the relay refuses
// (ADDRESS_REFUSED), is an address the engine refuses,
// and a relay that could not reach the database is
// *handoff.RelayDatabaseError.
func relayProbeError(err error) error {
	var closed *pgdial.RelayClosedError
	switch {
	case err == nil:
		return nil
	case errors.Is(err, pgdial.ErrRelayHost), errors.Is(err, pgdial.ErrRelayNotVerifyFull), errors.Is(err, pgdial.ErrRelayMultiHost),
		errors.Is(err, pgdial.ErrRelayDirectTLS), errors.Is(err, pgdial.ErrRelayGrantProtocol):
		return fmt.Errorf("%w: %w", setupcode.ErrAddressInvalid, err)
	case errors.As(err, &closed) && closed.ReachReason() == handoff.ReasonAddressRefused:
		// The granted host resolves into a range the relay refuses: the
		// reach reason ADDRESS_REFUSED, which is ADDRESS_INVALID.
		return &handoff.ReachError{Reason: closed.ReachReason()}
	case errors.As(err, &closed) && closed.Name() == handoff.RelayCloseUnreachable:
		return &handoff.RelayDatabaseError{Address: closed.Address()}
	}
	return err
}

// relayOutcome is how a dial through the relay ended, as status reads it.
func relayOutcome(err error) handoff.RelayOutcome {
	if err == nil {
		return handoff.RelayOutcome{Connected: true}
	}
	var closed *pgdial.RelayClosedError
	if errors.As(err, &closed) {
		return handoff.RelayOutcome{Close: closed.Name(), Address: closed.Address(), Reach: closed.ReachReason()}
	}
	return handoff.RelayOutcome{}
}

// reserveSet is a run's spare relay connections and first-login gates, one
// of each per agent name: a pool the engine builds anew (a reload, a
// changed limit) keeps them, so a refused password is not sent again.
type reserveSet struct {
	// dir is the engine's state directory, where each agent's gate keeps
	// the credentials the database refused through the relay; "" keeps
	// them in memory.
	dir string

	mu sync.Mutex
	m  map[string]agentRelayState
	// checks are the agents' .pending checks for the run, kept across a
	// rebuild like the gates.
	checks map[string]*handoff.PendingCheck
}

// pendingCheck is agent's .pending check for the run; a nil set gives each
// caller its own.
func (s *reserveSet) pendingCheck(agent string) *handoff.PendingCheck {
	if s == nil {
		return handoff.NewPendingCheck()
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.checks == nil {
		s.checks = map[string]*handoff.PendingCheck{}
	}
	c, ok := s.checks[agent]
	if !ok {
		c = handoff.NewPendingCheck()
		s.checks[agent] = c
	}
	return c
}

// gate is agent's first-login gate, with its refused credentials kept in
// dir when there is one.
func (s *reserveSet) gate(agent string) *pgdial.LoginGate {
	if s == nil || s.dir == "" {
		return pgdial.NewLoginGate(nil)
	}
	return pgdial.NewLoginGate(handofffiles.RefusedLoginFile{Dir: s.dir, Agent: agent})
}

type agentRelayState struct {
	reserve *pgdial.Reserve
	logins  *pgdial.LoginGate
}

// of is agent's spare relay connection and first-login gate, shared by
// every source made for it in the run. A nil set gives each caller its
// own.
func (s *reserveSet) of(agent string) (*pgdial.Reserve, *pgdial.LoginGate) {
	if s == nil {
		return pgdial.NewReserve(), pgdial.NewLoginGate(nil)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]agentRelayState{}
	}
	r, ok := s.m[agent]
	if !ok {
		r = agentRelayState{reserve: pgdial.NewReserve(), logins: s.gate(agent)}
		s.m[agent] = r
	}
	return r.reserve, r.logins
}

// maxPendingCredentialBytes bounds the .pending credential read for the
// grant's database: a connection string is well under it.
const maxPendingCredentialBytes = 64 << 10

// agentDatabases is the databases an agent uses now, for its grant
// (handoff.RelayGrants.Follow): the one its credential url names, and the
// one its .pending credential names while one waits, read again at each
// call. A credential that does not parse names none.
func agentDatabases(url string, files handoff.AgentFiles) func() []setupcode.Address {
	return func() []setupcode.Address {
		var dbs []setupcode.Address
		for _, dsn := range []string{url, pendingCredential(files)} {
			if dsn == "" {
				continue
			}
			cc, err := pgdial.ConnConfig(dsn)
			if err != nil {
				continue
			}
			dbs = append(dbs, setupcode.Address{Host: cc.Host, Port: int(cc.Port), Database: cc.Database})
		}
		return dbs
	}
}

// pendingCredential is the agent's .pending credential, "" when there is
// none or it cannot be read.
func pendingCredential(files handoff.AgentFiles) string {
	dsn, _, err := files.ReadPending(maxPendingCredentialBytes)
	if err != nil {
		return ""
	}
	return dsn
}
