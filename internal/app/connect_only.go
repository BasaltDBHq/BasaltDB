package app

import (
	"context"
	"fmt"
	"log/slog"
	"net/http"
	"runtime"
	"time"

	"github.com/basaltdbhq/basaltdb/internal/handoff/in/handoffmcp"

	"github.com/jackc/pgx/v5"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/bothostspec"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
	"github.com/basaltdbhq/basaltdb/internal/handoff"
	"github.com/basaltdbhq/basaltdb/internal/handoff/out/connectrpc"
	"github.com/basaltdbhq/basaltdb/internal/handoff/out/handofffiles"
)

// handoffOptions reach the connect service and the collected database for
// the agents of a connect-only setup code. The zero value is the
// contract's: the connect service at handoff.ServiceURL, the system's
// resolver, dialer and certificate roots, and the real clock. Tests give
// their own, by construction only: nothing in the config or the
// environment changes them.
type handoffOptions struct {
	ServiceURL string
	HTTP       *http.Client
	Prober     handoff.Prober
	// Now is the clock a waiting connect-only setup uses; nil is time.Now.
	Now func() time.Time
	// Schedule is the engine key's shared schedule of its collect and link
	// calls. The caller makes one per process and keeps it across reloads,
	// so a RATE_LIMITED wait outlives a reload; nil gives each run its own.
	Schedule *handoff.Schedule
}

func (o handoffOptions) serviceURL() string {
	if o.ServiceURL == "" {
		return handoff.ServiceURL
	}
	return o.ServiceURL
}

func (o handoffOptions) now() func() time.Time {
	if o.Now != nil {
		return o.Now
	}
	return time.Now
}

// connectOnlyAgent says whether a's pending setup is a connect-only one the
// engine serves with ConnectOnly, finishing a confirmation it stopped in
// (handoff.ServesConnectOnly).
func connectOnlyAgent(env agentEnv, a config.Agent, log *slog.Logger) (bool, error) {
	files := handofffiles.SetupFiles{ConfigPath: env.configPath, Agent: a.Name, CredFile: a.Store.CredentialFile, Pins: trustPins{}}
	return handoff.ServesConnectOnly(a.Setup, env.strictRoot(), files, log)
}

// newConnectOnlyRuntime serves agent a while its connect-only setup waits:
// no credential, no connection, status and confirm_database only, and the
// collect loop. Its runtime closes nothing.
func newConnectOnlyRuntime(env agentEnv, a config.Agent, log *slog.Logger) (agentRuntime, error) {
	cmds, err := newCommands(a.Name, env.configPath, runtime.GOOS, AgentServiceManager())
	if err != nil {
		return agentRuntime{}, err
	}
	if !env.cfg.Service() {
		cmds = cmds.Foreground()
	}
	var collector handoff.Collector = handoff.NoKeyCollector{}
	switch {
	case env.strictRoot():
		collector = handoff.RootCollector{}
		log.Warn("the agent waits for its database's address, which an engine started as root does not collect: start the engine as the agent's OS user; " + bothostspec.NotRecognized)
	case env.keys != nil:
		collector = env.collectClient()
	}
	reload := env.reload
	if reload == nil {
		reload = func() {}
	}
	// A strict root engine never collects, so it reads no probe cache
	// either.
	var cache handoff.ProbeCache
	if !env.strictRoot() {
		cache = handoff.NewFileCache(handofffiles.ProbeCacheFile{Dir: env.stateDir})
	}
	if g := env.grants.Agent(a.Name); g != nil {
		// No credential yet: the grant that comes with the collected
		// address is not checked against one.
		g.Follow(nil)
	}
	// The agent's own reach probe through its relay, over its own grant.
	prober := env.handoff.Prober
	prober.Relay = env.relayReach(a.Name)
	pending, err := handoff.New(handoff.Options{
		Agent: a.Name, Setup: *a.Setup, Collector: collector, Prober: prober,
		Files:   handofffiles.SetupFiles{ConfigPath: env.configPath, Agent: a.Name, CredFile: a.Store.CredentialFile, Pins: trustPins{}},
		Changed: reload, Log: log.With("component", "connect"), Now: env.handoff.now(), Cache: cache,
		Path: pathChooser(env.handoff), Grants: env.grants.Agent(a.Name),
		Providers: env.handoff.Prober.Providers,
		Link:      env.linker != nil,
	})
	if err != nil {
		return agentRuntime{}, fmt.Errorf("agent %s: %w", a.Name, err)
	}
	co := handoffmcp.ConnectOnly{
		Name: a.Name, Commands: cmds, OperatedBy: env.cfg.OperatedBy, SameUser: !env.cfg.Service(), StartedBy: env.startedBy,
		PagesBase: env.pagesBase, PagesOrigin: env.pagesOrigin, ConnectBudget: env.cfg.ConnectLinkBudget(),
		Vault: env.vault, Handoff: pending, Log: log, Now: env.handoff.now(),
		Errors: AgentErrors(), LatestGuardVersion: agentEngineHost().LatestGuardVersion,
		Guide: connectOnlyGuide,
	}
	log.Info("the agent waits for its database's address from the connect page; only status and confirm_database answer", "setupId", a.Setup.SetupID)
	return agentRuntime{
		tools: degradedTools(co.Call),
		run:   pending.Run,
		close: func() {},
	}, nil
}

// collectClient is the connect service's client of the engine's collect and
// link calls, signed with its key, on the engine key's shared schedule.
// env.keys is set.
func (env agentEnv) collectClient() *handoff.Client {
	return handoff.NewClient(connectrpc.New(env.handoff.HTTP, env.handoff.serviceURL()), env.keys, env.handoff.now()).Paced(env.handoff.Schedule)
}

// newLinker is the engine's link loop (CONTRACT.md, Accounts on the connect
// service, The engine's signed link): only on an agent-operated engine
// with its key, never run as root but on a recognized bot computer. nil
// otherwise: a person-operated engine makes no call.
func newLinker(env agentEnv, log *slog.Logger) *handoff.Linker {
	if !env.cfg.AgentOperated() || env.strictRoot() || env.keys == nil {
		return nil
	}
	return handoff.NewLinker(handoff.LinkerOptions{
		Files: handofffiles.EngineLinks{ConfigPath: env.configPath}, Client: env.collectClient(), Grants: env.grants,
		Log: log.With("component", "connect"), Now: env.handoff.now(),
	})
}

// grantRenewer renews the relay grants with the connect service's
// RenewRelayGrant, signed with keys; nil without keys.
func grantRenewer(o handoffOptions, keys handoff.Signer) handoff.GrantRenewer {
	if keys == nil {
		return nil
	}
	return handoff.NewClient(connectrpc.New(o.HTTP, o.serviceURL()), keys, o.now())
}

// newRepin is the collect loop of agent a's certificateChanged setup
// (CONTRACT.md, A changed certificate on persona 2), or nil when it has
// none, the engine runs as root (but on a recognized bot computer) or its
// key is refused: the certificate is collected only with the engine's key
// and as the engine's user.
func newRepin(env agentEnv, a config.Agent, cc *pgx.ConnConfig, log *slog.Logger) func(context.Context) {
	if a.Setup == nil || !a.Setup.CollectsCertificate() || env.strictRoot() || env.keys == nil {
		return nil
	}
	t := setupcode.ConnTarget(env.handoff.Prober.Providers, cc.Host, int(cc.Port), cc.Database, cc.User)
	r, err := handoff.NewRepin(handoff.RepinOptions{
		Setup: *a.Setup, Credential: setupcode.Address(t),
		Collector: env.collectClient(),
		Prober:    env.handoff.Prober,
		Files:     handofffiles.RepinSetupFiles{SetupFiles: handofffiles.SetupFiles{ConfigPath: env.configPath, Agent: a.Name, CredFile: a.Store.CredentialFile, Pins: trustPins{}}},
		Log:       log.With("component", "connect"), Now: env.handoff.now(),
	})
	if err != nil {
		log.Warn("the pending certificateChanged setup cannot be collected for", "err", err)
		return nil
	}
	log.Info("the agent's pinned database presents another certificate; collecting the one trusted on the connect page", "setupId", a.Setup.SetupID)
	return r.Run
}

// pathChooser is the choice between the direct path and the relay, which
// repeats the web-only check on this machine; always direct when the prober
// has no such check.
func pathChooser(o handoffOptions) *handoff.PathChooser {
	if o.Prober.WebOnly == nil {
		return nil
	}
	return &handoff.PathChooser{Check: o.Prober.WebOnly.Check, Now: o.now()}
}
