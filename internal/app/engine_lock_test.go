//go:build linux || darwin

package app

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/engine"
	"github.com/basaltdbhq/basaltdb/internal/lib/pidlock"
	"github.com/basaltdbhq/basaltdb/internal/platform/cli"
)

// lockRig is a same-user engine config with an agent that is never
// served: enough to start the engine command up to its lock.
func lockRig(t *testing.T) (cfgPath string, cfg config.Config) {
	t.Helper()
	dir, err := os.MkdirTemp("", "blk") // short: macOS bounds socket paths
	require.NoError(t, err)
	dir, err = filepath.EvalSymlinks(dir)
	require.NoError(t, err)
	t.Cleanup(func() { os.RemoveAll(dir) })
	cfgPath = filepath.Join(dir, "config", "engine.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(cfgPath), 0o700))
	cred := filepath.Join(dir, "config", "bot.url")
	require.NoError(t, os.WriteFile(cred, []byte("postgres://bot@localhost/db\n"), config.FileMode))
	me, err := user.Current()
	require.NoError(t, err)
	raw, err := json.Marshal(map[string]any{
		"socketDir": filepath.Join(dir, "run"), "stateDir": filepath.Join(dir, "state"),
		"pagesAddr": "off", "mode": "SAME_USER",
		"agents": []map[string]any{{"name": "bot", "osUser": me.Username, "store": map[string]any{"kind": "POSTGRES", "credentialFile": cred}}},
	})
	require.NoError(t, err)
	require.NoError(t, config.WriteFile(cfgPath, raw))
	cfg, err = config.Load(cfgPath)
	require.NoError(t, err)
	return cfgPath, cfg
}

// A second basalt engine on a config whose engine runs refuses at once,
// before it watches its binary, says so, and leaves the running engine's
// lock and pid as they were.
func TestSecondEngineRefusesAtOnce(t *testing.T) {
	t.Parallel()
	cfgPath, cfg := lockRig(t)
	first, err := takeEngineLock(cfg, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	defer first.Release()
	lockFile := engine.LockPath(cfg.SocketDir)
	want, err := os.ReadFile(lockFile)
	require.NoError(t, err)
	require.Equal(t, strconv.Itoa(os.Getpid())+"\n", string(want))

	var out, errb bytes.Buffer
	code := runEngineOn(context.Background(), []string{"--config", cfgPath}, cli.Stdio{In: strings.NewReader(""), Out: &out, Err: &errb}, osHost{})
	require.NotEqual(t, cli.ExitOK, code)
	require.Contains(t, errb.String(), "another engine already runs on this config")
	require.Contains(t, errb.String(), "the running one is untouched")
	require.NotContains(t, errb.String(), "watches its binary for an upgrade", "refused before anything else started")

	got, err := os.ReadFile(lockFile)
	require.NoError(t, err)
	require.Equal(t, want, got, "the running engine's pid is still in its lock file")
	_, err = pidlock.AcquireLock(lockFile)
	var running *pidlock.AlreadyRunningError
	require.ErrorAs(t, err, &running, "the running engine still holds the lock")
	require.Equal(t, os.Getpid(), running.PID)
}

// Refused attempts do not release the first's lock when they let go of
// their own handle, and the lock is free again once the first exits.
func TestEngineLockHeldUntilRelease(t *testing.T) {
	t.Parallel()
	_, cfg := lockRig(t)
	log := slog.New(slog.DiscardHandler)
	first, err := takeEngineLock(cfg, log)
	require.NoError(t, err)
	for range 3 {
		_, err = takeEngineLock(cfg, log)
		require.ErrorContains(t, err, "another engine already runs")
	}
	first.Release()
	again, err := takeEngineLock(cfg, log)
	require.NoError(t, err)
	again.Release()
}
