package app

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/bothostspec"
	"github.com/basaltdbhq/basaltdb/internal/engine/in/enginecli"
	"github.com/basaltdbhq/basaltdb/internal/platform/cli"
	"github.com/basaltdbhq/basaltdb/internal/platform/osservice"
)

// rootBotMachine is the fake host as root on a recognized bot computer:
// root's second config path is the engine folder's (cli.BotConfigMachine).
type rootBotMachine struct {
	*fakeHost
	host bothostspec.Host
}

func (m rootBotMachine) BotEngineConfig() string { return m.host.ConfigPath() }

// After the engine removed itself on a recognized bot computer (its engine
// folder emptied, no engine.json), a root basalt mcp starts nothing, makes
// nothing in the engine folder, and status answers REMOVED. Not parallel:
// the bot computer is the process's.
func TestRootMCPOnABotComputerAfterRemovalAnswersRemoved(t *testing.T) {
	for _, p := range []string{osservice.UnitPath(runtime.GOOS), osservice.RemovalJobUnit(runtime.GOOS)} {
		if _, err := os.Lstat(p); err == nil {
			t.Skip("this machine has the engine service installed")
		}
	}
	h := newFakeHost(t)
	h.euid = 0
	anchor := filepath.Join(h.configDir, "kept", "basalt")
	muse := bothostspec.Host{Name: "Muse", Anchor: anchor, EngineDir: filepath.Join(anchor, "basalt-engine"), Binary: filepath.Join(anchor, "bin", "basalt")}
	require.NoError(t, os.MkdirAll(muse.EngineDir, 0o700))
	useBotHosts(t, &stepBotHosts{host: muse})
	system := filepath.Join(h.configDir, "etc", "basalt", "engine.json")

	machine := rootBotMachine{fakeHost: h, host: muse}

	// A shim that started while the config was there, and one that starts
	// after the removal, when there is no config anywhere.
	raw := `{"socketDir": "` + filepath.Join(muse.EngineDir, "run") + `", "stateDir": "` + filepath.Join(muse.EngineDir, "state") +
		`", "agents": [{"name": "muse_bot", "osUser": "root", "store": {"kind": "POSTGRES", "credentialFile": "` + filepath.Join(muse.EngineDir, "agents", "muse_bot.url") + `"}}]}`
	require.NoError(t, os.WriteFile(muse.ConfigPath(), []byte(raw), 0o600))
	for _, before := range []bool{true, false} {
		line := rootMCPStatus(t, machine, system, func() {
			if before {
				require.NoError(t, os.Remove(muse.ConfigPath()), "the removal empties the engine folder")
			}
		})
		require.Contains(t, line, "REMOVED", "started before the removal: %v: %s", before, line)
		require.NotContains(t, line, "ENGINE_START_FAILED")
	}

	entries, err := os.ReadDir(muse.EngineDir)
	require.NoError(t, err)
	require.Empty(t, entries, "nothing is made in the emptied engine folder")
	require.NoDirExists(t, filepath.Dir(system))
}

// rootMCPStatus runs basalt mcp --agent muse_bot as root on m, runs
// between (the removal) after initialize, and returns its answer to status.
func rootMCPStatus(t *testing.T, m rootBotMachine, system string, between func()) string {
	t.Helper()
	in, inW := io.Pipe()
	outR, outW := io.Pipe()
	var errw bytes.Buffer
	done := make(chan int, 1)
	go func() {
		done <- enginecli.RunMCPAt(context.Background(), []string{"--agent", "muse_bot"},
			cli.Stdio{In: in, Out: outW, Err: &errw}, m, engineCLIHost{}, system)
		_ = outW.Close()
	}()
	r := bufio.NewReader(outR)
	_, err := fmt.Fprintln(inW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`)
	require.NoError(t, err)
	_, err = r.ReadString('\n')
	require.NoError(t, err)
	between()
	_, err = fmt.Fprintln(inW, `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"status","arguments":{}}}`)
	require.NoError(t, err)
	line, err := r.ReadString('\n')
	require.NoError(t, err)
	require.NoError(t, inW.Close())
	go func() { _, _ = io.Copy(io.Discard, outR) }()
	require.Equal(t, cli.ExitOK, <-done, errw.String())
	return line
}

// basalt mcp's starter as root: nothing on a computer that is not a
// recognized bot computer, whatever the config; on a recognized one,
// nothing for a config root does not own. Not parallel: the bot computer
// is the process's.
func TestRootEngineStarterNeedsABotComputer(t *testing.T) {
	dir := t.TempDir()
	anchor := filepath.Join(dir, "basalt")
	muse := bothostspec.Host{Name: "Muse", Anchor: anchor, EngineDir: filepath.Join(anchor, "basalt-engine"), Binary: filepath.Join(anchor, "bin", "basalt")}
	require.NoError(t, os.MkdirAll(muse.EngineDir, 0o700))
	cfg := config.Config{Mode: config.ModeSameUser, SocketDir: filepath.Join(muse.EngineDir, "run"), StateDir: filepath.Join(muse.EngineDir, "state")}
	require.NoError(t, os.WriteFile(muse.ConfigPath(), []byte("{}"), 0o600))
	socket := filepath.Join(cfg.SocketDir, "muse_bot.sock")
	log := slog.New(slog.DiscardHandler)

	useBotHosts(t, &stepBotHosts{fact: bothostspec.ErrNotRecognized})
	start, _ := engineCLIHost{}.EngineStarter(muse.ConfigPath(), socket, &cfg, 0, muse.Binary, log)
	require.Nil(t, start, "a root shim on any other computer never starts an engine")

	if os.Geteuid() == 0 {
		return // the files are root's here
	}
	useBotHosts(t, &stepBotHosts{host: muse})
	start, _ = engineCLIHost{}.EngineStarter(muse.ConfigPath(), socket, &cfg, 0, muse.Binary, log)
	require.Nil(t, start, "a config root does not own starts nothing")
	require.NoDirExists(t, cfg.SocketDir)
}
