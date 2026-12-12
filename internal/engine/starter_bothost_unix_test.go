//go:build unix

package engine_test

import (
	"context"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/bothostspec"
	"github.com/basaltdbhq/basaltdb/internal/engine"
)

// botRig is a starter rig whose folder is a recognized bot computer's
// engine folder: engine.json, run/ and state/ in it, all root's.
type botRig struct {
	*starterRig
	host bothostspec.Host
	// owners are the owners Owner answers by path; root for any other.
	owners map[string]int
	exe    atomic.Value
}

func newBotRig(t *testing.T) *botRig {
	t.Helper()
	r := newStarterRig(t)
	dir := filepath.Dir(r.cfg.SocketDir)
	anchor := filepath.Dir(dir)
	// The bot's binary: another file than the one basalt mcp resolved.
	bin := filepath.Join(t.TempDir(), "basalt")
	require.NoError(t, os.WriteFile(bin, []byte("#!/bin/sh\n"), 0o755))
	host := bothostspec.Host{Name: "Bot", KeptFolder: filepath.Dir(anchor), Anchor: anchor, EngineDir: dir, Binary: bin}
	return &botRig{starterRig: r, host: host, owners: map[string]int{}}
}

func (b *botRig) configPath() string { return b.host.ConfigPath() }

// deps are the rig's deps as root on the bot computer: every path root's
// unless owners says otherwise, and the binary each launch ran recorded.
func (b *botRig) deps() engine.StarterDeps {
	d := b.starterRig.deps(0, nil)
	d.BotHost = b.host
	d.Owner = func(path string) (int, error) {
		if uid, ok := b.owners[path]; ok {
			if uid < 0 {
				return 0, os.ErrNotExist
			}
			return uid, nil
		}
		return 0, nil
	}
	launch := d.Launch
	d.Launch = func(exe string, args []string, logFile *os.File) error {
		b.exe.Store(exe)
		// The engine binds its socket over a stale one a replacement left.
		_ = os.Remove(b.socket())
		return launch(exe, args, logFile)
	}
	return d
}

func (b *botRig) starter(d engine.StarterDeps, configPath string, cfg *config.Config) func(context.Context) error {
	start, _ := engine.NewStarter(holdOff{}, d, configPath, b.socket(), cfg, 0, b.exe0(), slog.New(slog.DiscardHandler))
	return start
}

// exe0 is the binary basalt mcp resolved for itself.
func (b *botRig) exe0() string { return b.starterRig.exe }

// A root shim on a recognized bot computer starts the engine of the config
// in its engine folder, from the bot's binary in the anchor.
func TestEngineStarterRootOnBotComputerStartsTheEngine(t *testing.T) {
	t.Parallel()
	b := newBotRig(t)
	start := b.starter(b.deps(), b.configPath(), &b.cfg)
	require.NotNil(t, start)

	require.NoError(t, start(context.Background()))

	require.EqualValues(t, 1, b.launches.Load())
	require.Equal(t, b.host.Binary, b.exe.Load(), "the engine runs from the bot's binary in the anchor")
	require.Equal(t, []string{"engine", "--supervise", "--config", b.configPath(), "--started-by", "mcp"}, b.args)
	fi, err := os.Stat(filepath.Join(b.cfg.StateDir, "engine.log"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	require.NoError(t, start(context.Background()))
	require.EqualValues(t, 1, b.launches.Load(), "an engine that runs is not started again")
}

// After a replacement the engine folder keeps the lock files and the socket
// of an engine whose process is gone: the shim starts exactly one engine.
func TestEngineStarterRootOnBotComputerStartsAfterAReplacement(t *testing.T) {
	t.Parallel()
	b := newBotRig(t)
	require.NoError(t, os.MkdirAll(b.cfg.SocketDir, 0o700))
	require.NoError(t, os.WriteFile(engine.LockPath(b.cfg.SocketDir), []byte("4242\n"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(b.cfg.SocketDir, "start.lock"), nil, 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(b.cfg.SocketDir, engine.SuperviseLock), []byte("4243\n"), 0o600))
	ln, err := net.Listen("unix", b.socket())
	require.NoError(t, err)
	ln.(*net.UnixListener).SetUnlinkOnClose(false)
	require.NoError(t, ln.Close())
	_, err = os.Lstat(b.socket())
	require.NoError(t, err, "the stale socket stays")

	start := b.starter(b.deps(), b.configPath(), &b.cfg)
	require.NotNil(t, start)
	require.NoError(t, start(context.Background()))
	require.EqualValues(t, 1, b.launches.Load())
}

// A root shim starts nothing on a recognized bot computer for any config
// but the one in its engine folder, owned by root, in a root engine folder,
// with its state and socket folders inside it.
func TestEngineStarterRootOnBotComputerStartsOnlyItsOwnConfig(t *testing.T) {
	t.Parallel()
	b := newBotRig(t)
	other := filepath.Join(filepath.Dir(b.host.EngineDir), "engine.json")
	outside := b.cfg
	outside.StateDir = filepath.Join(b.host.Anchor, "state")
	outsideSockets := b.cfg
	outsideSockets.SocketDir = filepath.Join(b.host.Anchor, "run")
	service := b.cfg
	service.Mode = config.ModeService
	cases := map[string]struct {
		path   string
		cfg    config.Config
		owners map[string]int
	}{
		"another config":              {path: other, cfg: b.cfg},
		"a config root does not own":  {path: b.configPath(), cfg: b.cfg, owners: map[string]int{b.configPath(): testEuid}},
		"an engine folder of another": {path: b.configPath(), cfg: b.cfg, owners: map[string]int{b.host.EngineDir: testEuid}},
		"no engine folder":            {path: b.configPath(), cfg: b.cfg, owners: map[string]int{b.host.EngineDir: -1}},
		"no config":                   {path: b.configPath(), cfg: b.cfg, owners: map[string]int{b.configPath(): -1}},
		"a state folder outside":      {path: b.configPath(), cfg: outside},
		"a socket folder outside":     {path: b.configPath(), cfg: outsideSockets},
		"a service config":            {path: b.configPath(), cfg: service},
	}
	for name, c := range cases {
		b.owners = c.owners
		if b.owners == nil {
			b.owners = map[string]int{}
		}
		require.Nil(t, b.starter(b.deps(), c.path, &c.cfg), name)
	}
}

// Root on a computer that is not a recognized bot computer starts nothing,
// whatever the config: the strict rule, unchanged.
func TestEngineStarterRootWithoutBotComputerStartsNothing(t *testing.T) {
	t.Parallel()
	b := newBotRig(t)
	for name, host := range map[string]bothostspec.Host{
		"none":                  {},
		"a host with no anchor": {Name: "Bot", EngineDir: b.host.EngineDir, Binary: b.host.Binary},
	} {
		d := b.deps()
		d.BotHost = host
		require.Nil(t, b.starter(d, b.configPath(), &b.cfg), name)
	}
	require.Zero(t, b.launches.Load())
}

// A non-root shim ignores the bot computer: its same-user start is as
// before, from its own binary.
func TestEngineStarterNonRootIgnoresTheBotComputer(t *testing.T) {
	t.Parallel()
	b := newBotRig(t)
	d := b.deps()
	d.Owner = func(string) (int, error) { return testEuid, nil }
	start, _ := engine.NewStarter(holdOff{}, d, "/x/engine.json", b.socket(), &b.cfg, testEuid, b.exe0(), slog.New(slog.DiscardHandler))
	require.NotNil(t, start)
	require.NoError(t, start(context.Background()))
	require.Equal(t, b.exe0(), b.exe.Load())
}

// After the engine removed itself (an empty engine folder, no engine.json),
// a root shim that started before starts nothing and makes nothing; one
// whose config root no longer owns starts nothing either.
func TestEngineStarterRootOnBotComputerAfterRemoval(t *testing.T) {
	t.Parallel()
	b := newBotRig(t)
	start := b.starter(b.deps(), b.configPath(), &b.cfg)
	require.NotNil(t, start)
	b.owners[b.configPath()] = -1
	require.ErrorIs(t, start(context.Background()), os.ErrNotExist)
	b.owners[b.configPath()] = testEuid
	require.ErrorContains(t, start(context.Background()), "not root")
	require.Zero(t, b.launches.Load())
	for _, dir := range []string{b.cfg.StateDir, b.cfg.SocketDir} {
		_, err := os.Lstat(dir)
		require.ErrorIs(t, err, os.ErrNotExist, "no folder is made again")
	}
}
