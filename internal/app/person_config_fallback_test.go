package app

import (
	"bufio"
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/engine/in/enginecli"
	"github.com/basaltdbhq/basaltdb/internal/platform/cli"
)

// The engine finds the same per-user config when it is started without
// --config by a user who is not root.
func TestEngineFindsThePerUserConfigWithoutTheConfigFlag(t *testing.T) {
	t.Parallel()
	if _, err := os.Stat(config.DefaultPath(runtime.GOOS)); err == nil {
		t.Skip("a system engine config is installed on this machine")
	}
	h := newFakeHost(t)
	user := filepath.Join(h.configDir, config.UserDirName, "engine.json")
	require.NoError(t, os.MkdirAll(filepath.Dir(user), 0o700))
	require.NoError(t, os.WriteFile(user, []byte(`not json`), 0o600))
	run := func(args ...string) string {
		var errOut bytes.Buffer
		code := runEngineOn(context.Background(), args, cli.Stdio{In: strings.NewReader(""), Out: &bytes.Buffer{}, Err: &errOut}, h)
		require.NotEqual(t, cli.ExitOK, code)
		return errOut.String()
	}
	require.Contains(t, run(), "engine.json", "the per-user config was loaded")
	require.NotContains(t, run(), config.DefaultPath(runtime.GOOS))
	require.Contains(t, run("--config", filepath.Join(h.configDir, "x.json")), "x.json")
}

// basalt mcp without --config reads the per-user config a rootless bot's init
// left, so status names the foreground engine command of that config.
func TestMCPFindsThePerUserConfigWithoutTheConfigFlag(t *testing.T) {
	t.Parallel()
	if _, err := os.Stat(config.DefaultPath(runtime.GOOS)); err == nil {
		t.Skip("a system engine config is installed on this machine")
	}
	h := newFakeHost(t)
	dir := filepath.Join(h.configDir, config.UserDirName)
	require.NoError(t, os.MkdirAll(dir, 0o700))
	path := filepath.Join(dir, "engine.json")
	cfg := `{"socketDir": "` + filepath.Join(dir, "run") + `", "operatedBy": "AGENT", "pagesUrl": "https://portal.basaltvault.app", "mode": "SAME_USER",
		"agents": [{"name": "bot", "osUser": "bot", "store": {"kind": "POSTGRES", "credentialFile": "` + filepath.Join(dir, "agents", "bot.url") + `"}, "initArgs": ["--agent=bot"]}]}`
	require.NoError(t, os.WriteFile(path, []byte(cfg), 0o600))
	// run calls status after initialize, holding input open until it is
	// answered: the server ends without answering once its input ends.
	run := func(args ...string) string {
		var errOut bytes.Buffer
		in, inW := io.Pipe()
		outR, outW := io.Pipe()
		exited := make(chan int, 1)
		go func() {
			exited <- enginecli.RunMCPOn(context.Background(), args, cli.Stdio{In: in, Out: outW, Err: &errOut}, h, engineCLIHost{})
			_ = in.Close()
			_ = outW.Close()
		}()
		_, err := io.WriteString(inW, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}`+"\n"+
			`{"jsonrpc":"2.0","method":"notifications/initialized"}`+"\n"+
			`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"status","arguments":{}}}`+"\n")
		require.NoError(t, err, errOut.String())
		r := bufio.NewReader(outR)
		var line string
		for !strings.Contains(line, `"id":2`) {
			line, err = r.ReadString('\n')
			require.NoError(t, err, errOut.String())
		}
		require.NoError(t, inW.Close())
		go func() { _, _ = io.Copy(io.Discard, outR) }()
		require.Equal(t, cli.ExitOK, <-exited, errOut.String())
		return line
	}
	require.Contains(t, run("--agent", "bot"), "basalt engine --config ")
	require.Contains(t, run("--agent", "bot"), path)
	// The one agent the config serves needs no --agent.
	require.Contains(t, run(), path)
}
