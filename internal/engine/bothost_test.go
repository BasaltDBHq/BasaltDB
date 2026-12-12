package engine_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/bothostspec"
	"github.com/basaltdbhq/basaltdb/internal/engine"
)

var museHost = bothostspec.Host{
	Name: "Muse", KeptFolder: "/kept", Anchor: "/kept/basalt",
	EngineDir: "/kept/basalt/basalt-engine", Binary: "/kept/basalt/bin/basalt",
}

// Strict root is root on a computer that is not a recognized bot computer:
// a zero host (nothing recognized, or nobody asked) stays strict, and no
// other user is ever strict root.
func TestStrictRoot(t *testing.T) {
	t.Parallel()
	require.True(t, engine.StrictRoot(0, bothostspec.Host{}))
	require.False(t, engine.StrictRoot(0, museHost))
	require.False(t, engine.StrictRoot(1000, bothostspec.Host{}))
	require.False(t, engine.StrictRoot(1000, museHost))
}

// museConfig is a config as basalt init --remote writes it on a bot
// computer: everything in the engine folder.
func museConfig() config.Config {
	return config.Config{
		SocketDir: "/kept/basalt/basalt-engine/run",
		StateDir:  "/kept/basalt/basalt-engine/state",
		Agents: []config.Agent{{
			Name: "bot", Store: config.PostgresStore("/kept/basalt/basalt-engine/agents/bot.url"),
		}},
	}
}

// On a recognized bot computer a root engine serves only the engine
// folder's config, with its state, sockets and credential files inside the
// engine folder; anything else is refused at start, naming the field.
func TestInBotEngineDirRefusesPathsOutsideTheEngineFolder(t *testing.T) {
	t.Parallel()
	const cfgPath = "/kept/basalt/basalt-engine/engine.json"
	require.NoError(t, engine.InBotEngineDir(0, museHost, cfgPath, museConfig(), "linux"))

	err := engine.InBotEngineDir(0, museHost, "/etc/basalt/engine.json", museConfig(), "linux")
	require.ErrorContains(t, err, "is not /kept/basalt/basalt-engine/engine.json")

	for _, tc := range []struct {
		field  string
		change func(*config.Config)
	}{
		{"stateDir", func(c *config.Config) { c.StateDir = "/var/lib/basalt" }},
		{"stateDir", func(c *config.Config) { c.StateDir = "" }}, // the default is outside
		{"stateDir", func(c *config.Config) { c.StateDir = "/kept/basalt/basalt-engine/../state" }},
		{"socketDir", func(c *config.Config) { c.SocketDir = "/run/basalt" }},
		{"socketDir", func(c *config.Config) { c.SocketDir = "/kept/basalt/basalt-engine-other/run" }},
		{"store.credentialFile of agent bot", func(c *config.Config) {
			c.Agents[0].Store = config.PostgresStore("/root/bot.url")
		}},
	} {
		cfg := museConfig()
		tc.change(&cfg)
		err := engine.InBotEngineDir(0, museHost, cfgPath, cfg, "linux")
		require.ErrorContains(t, err, "outside the engine folder /kept/basalt/basalt-engine", tc.field)
		require.ErrorContains(t, err, "Fix "+tc.field+" in the config")
	}
}

// Every other process keeps today's rules: root on a computer that is not
// recognized, and any non-root engine, are never checked here.
func TestInBotEngineDirChecksNothingElsewhere(t *testing.T) {
	t.Parallel()
	cfg := museConfig()
	cfg.StateDir, cfg.SocketDir = "/var/lib/basalt", "/run/basalt"
	require.NoError(t, engine.InBotEngineDir(0, bothostspec.Host{}, "/etc/basalt/engine.json", cfg, "linux"))
	require.NoError(t, engine.InBotEngineDir(1000, museHost, "/home/me/.config/basalt/engine.json", cfg, "linux"))
}
