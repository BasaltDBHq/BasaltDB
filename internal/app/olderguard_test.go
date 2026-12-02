//go:build linux || darwin

package app

import (
	"context"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver/mcptest"
	"github.com/basaltdbhq/basaltdb/internal/platform/postgres/guard/guardtest"
)

// olderGuard is a same-user engine setup for agent bot: its database, its
// engine config and its credential file, in a socket directory short
// enough for macOS.
type olderGuard struct {
	d          *guardtest.DB
	configPath string
	socketDir  string
}

// startEngine runs the engine in this process on g's config until the test
// ends, as the person runs it in the foreground.
func (g olderGuard) startEngine(t *testing.T) {
	t.Helper()
	cfg, err := config.Load(g.configPath)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runWith(ctx, cfg, g.configPath, slog.New(slog.DiscardHandler), restartOptions{})
	}()
	t.Cleanup(func() {
		cancel()
		require.NoError(t, <-done)
	})
	sock := config.SocketPath(g.socketDir, "bot")
	require.Eventually(t, func() bool {
		c, err := net.Dial("unix", sock)
		if err != nil {
			return false
		}
		c.Close()
		return true
	}, 10*time.Second, 20*time.Millisecond)
}

// callTool calls tool on the running engine's socket for bot, as basalt
// mcp does, and returns the result text.
func (g olderGuard) callTool(t *testing.T, tool string) string {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	text, _, err := mcptest.CallSocket(ctx, config.SocketPath(g.socketDir, "bot"), tool, nil)
	require.NoError(t, err)
	return text
}
