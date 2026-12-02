package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/core/servicespec"
	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
	"github.com/basaltdbhq/basaltdb/internal/platform/cli"
	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
	"github.com/basaltdbhq/basaltdb/internal/platform/osservice"
	"github.com/basaltdbhq/basaltdb/internal/platform/postgres/guard"
	"github.com/basaltdbhq/basaltdb/internal/platform/postgres/pluginledger"
	"github.com/basaltdbhq/basaltdb/internal/plugin"
	"github.com/basaltdbhq/basaltdb/internal/plugin/out/pluginfs"
	"github.com/basaltdbhq/basaltdb/internal/plugin/out/pluginpath"
	"github.com/basaltdbhq/basaltdb/internal/plugin/out/pluginstate"
	"github.com/basaltdbhq/basaltdb/internal/plugin/out/plugintransport/child"
	"github.com/basaltdbhq/basaltdb/internal/plugin/out/plugintransport/dial"
)

// The plugin host (internal/plugin) holds
// the plugin feature: verifying, running and feeding plugins, and their
// approvals. This file builds what it reaches the outside world with and
// hands it over: the path rule, the guard's plugin ledger, the transports,
// the OS units and the MCP methods of an upload.

func init() {
	// The path rule is the one port the host's free functions read, so it is
	// installed once for the process; every other port travels in the
	// options.
	plugin.UsePathRules(pluginpath.Rules{})
}

// pluginPorts are the adapters the plugin feature is built on.
var pluginPorts = plugin.Ports{
	Guard:            pluginledger.Ledger{},
	InGroup:          osservice.InGroup,
	SystemdOverrides: osservice.SystemdOverridesOnMachine,
	NewUnitHost: func(host servicespec.PluginHost) plugin.UnitHost {
		return osservice.NewPluginUnitHost(host)
	},
	ReadConfig:      readEngineConfig,
	WriteFeedCursor: pluginstate.WriteFeedCursor,
	ReadFeedCursor:  pluginstate.ReadFeedCursor,
	Files:           pluginfs.Files{},
}

// readEngineConfig is the plugin watch's read of engine.json: the engine
// command's own (cli.LoadEngineConfigAs), so as root it is the hardened read.
func readEngineConfig(euid int, path string) (config.Config, []byte, error) {
	return cli.ReadEngineConfigAs(shell{}, euid, path)
}

// pluginRunsDirName is the directory under the engine's state directory
// that holds its plugin run records.
const pluginRunsDirName = "plugin-runs"

// pluginRuns is where a same-user engine records the local plugin processes
// it starts, after reaping what an earlier run of it left: processes still
// running and their socket directories (CONTRACT.md, Plugins, Transports).
// It runs under the engine lock, before any plugin starts, whether or not a
// plugin is enabled now. A service engine runs its approved engine-kept
// local entries itself, so it records and reaps them as a same-user engine
// does; an engine run as root starts no local plugin: nil.
func pluginRuns(cfg config.Config, stateDir string, euid int, log *slog.Logger) *child.Runs {
	_ = cfg
	if euid == 0 || stateDir == "" {
		return nil
	}
	dir := filepath.Join(stateDir, pluginRunsDirName)
	child.Reap(dir, log)
	return &child.Runs{Dir: dir}
}

// pluginOptions are how the engine reaches its plugins.
type pluginOptions struct {
	euid int
	// runs records each local plugin process the engine starts (pluginRuns).
	runs     *child.Runs
	stateDir string
	// kept is a service engine's own entries; nil in same-user mode.
	kept *plugin.Store
}

func (o pluginOptions) engine() plugin.Options {
	return plugin.NewOptions(nil, o.euid, o.stateDir, o.kept, dial.Dialer{Runs: o.runs}, pluginPorts)
}

func newEnginePlugins(cfg config.Config, configPath string, o pluginOptions, log *slog.Logger) *plugin.Plugins {
	return plugin.NewPlugins(cfg, configPath, o.engine(), log)
}

func newEnginePluginsFor(cfg config.Config, configPath string, o pluginOptions, log *slog.Logger) *plugin.Plugins {
	return plugin.NewFor(cfg, configPath, o.engine(), log)
}

func openKeptStore(cfg config.Config, stateDir string, log *slog.Logger) *plugin.Store {
	return plugin.OpenKeptStore(pluginPorts.Files, cfg, stateDir, log)
}

// pluginLedger is one agent's ledger as the plugin event writer reaches it:
// the agent's own connection, and the engine's admission of the agent (nil
// admits it).
type pluginLedger struct {
	db    guard.Querier
	admit func(context.Context) error
}

func pluginLedgers(m map[string]pluginLedger) map[string]plugin.AgentLedger {
	out := make(map[string]plugin.AgentLedger, len(m))
	for name, l := range m {
		out[name] = plugin.NewAgentLedger(l.db, l.admit, pluginPorts)
	}
	return out
}

func recordPluginEvents(ctx context.Context, cfg config.Config, configPath string, ep *plugin.Plugins, ledgers map[string]pluginLedger, log *slog.Logger) {
	plugin.RecordEvents(ctx, pluginPorts.Files, cfg, configPath, ep, pluginLedgers(ledgers), log)
}

// pluginAdmit is svc's admission for plugin records: plugin.ErrNotAdmitted
// when the agent is served status only (no guard, an outdated one, a pending
// setup), the probe's error when its database does not answer, mapped by the
// plugin ledger when the database answered it.
func pluginAdmit(svc *Service) func(context.Context) error {
	return func(ctx context.Context) error {
		err := svc.Admit(ctx)
		var te *toolresult.ToolError
		var se *guidance.SetupError
		if errors.As(err, &te) || errors.As(err, &se) {
			return fmt.Errorf("%w: %w", plugin.ErrNotAdmitted, err)
		}
		return pluginledger.MapError(err)
	}
}

// keptAgent is an agent as the plugin methods reach it.
type keptAgent struct {
	db       guard.Querier
	host     string
	port     uint16
	database string
}

func openKeptPlugins(cfg config.Config, configPath string, store *plugin.Store, ep *plugin.Plugins, agents map[string]keptAgent, log *slog.Logger) *plugin.KeptPlugins {
	kept := make(map[string]plugin.KeptAgent, len(agents))
	for name, a := range agents {
		kept[name] = plugin.NewKeptAgent(a.db, a.host, a.port, a.database)
	}
	return plugin.OpenKeptPlugins(cfg, configPath, store, ep, kept, log, pluginPorts)
}

// pluginRequests serve the agents' request_plugin calls with the
// engine-kept entries, and the upload methods of an agent's own socket.
type pluginRequests struct {
	*plugin.Requests
}

func newPluginRequests(uids map[string]uint32, admitted []uint32) *pluginRequests {
	return &pluginRequests{Requests: plugin.NewRequests(uids, admitted)}
}

// uploads take the plugin files basalt mcp uploads for caller over its own
// socket (CONTRACT.md, MCP tools, request_plugin).
func (p *pluginRequests) uploads(caller string, served func() error) mcpserver.Uploads {
	if p == nil {
		return nil
	}
	return pluginUploads{p: p, caller: caller, served: served}
}

type pluginUploads struct {
	p      *pluginRequests
	caller string
	served func() error
}

func (u pluginUploads) Begin(ctx context.Context) (string, int, error) {
	out, err := u.p.UploadBegin(ctx, u.caller, u.served)
	if err != nil {
		return "", 0, plugin.UploadError(err)
	}
	return out.UploadID.String(), out.MaxPartBytes, nil
}

func (u pluginUploads) Part(ctx context.Context, uploadID, path string, offset int64, data []byte) (string, int64, error) {
	raw, err := json.Marshal(map[string]any{
		"uploadId": uploadID, "path": path, "offset": offset, "data": base64.RawURLEncoding.EncodeToString(data),
	})
	if err != nil {
		return "", 0, plugin.UploadError(err)
	}
	out, err := u.p.UploadPart(ctx, u.caller, u.served, raw)
	if err != nil {
		return "", 0, plugin.UploadError(err)
	}
	return out.Path, out.Size, nil
}
