package shim_test

import (
	"context"
	"errors"
	"net"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
	"github.com/basaltdbhq/basaltdb/internal/platform/cli"
	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
	"github.com/basaltdbhq/basaltdb/internal/platform/shim"
)

// fakeAccess answers the access check with a fixed answer or error, and
// keeps the setup id it was asked about.
type fakeAccess struct {
	answer mcpserver.Access
	err    error
	asked  *string
}

func (f fakeAccess) CheckAccess(_ context.Context, setupID string) (mcpserver.Access, error) {
	*f.asked = setupID
	return f.answer, f.err
}

// basalt init --remote's check reaches the engine over the agent's socket
// and gets its answer, or the engine's tool error when it cannot reach the
// database; an engine without the check, and a socket nothing listens on,
// say that nothing was checked.
func TestCheckAccessOverTheAgentSocket(t *testing.T) {
	t.Parallel()

	t.Run("answer", func(t *testing.T) {
		t.Parallel()
		socket := filepath.Join(socketDir(t), "bot.sock")
		var asked string
		want := mcpserver.Access{Login: mcpserver.AccessPending, GuardVersion: 14, SetupRecorded: true}
		serveEngine(t, socket, mcpserver.NewServer(mcpserver.Info{Version: "engine"}).WithAccessCheck(fakeAccess{answer: want, asked: &asked}))
		got, err := shim.CheckAccess(t.Context(), socket, "0194d6a4-0000-7000-8000-000000000000")
		require.NoError(t, err)
		require.Equal(t, want, got)
		require.Equal(t, "0194d6a4-0000-7000-8000-000000000000", asked)
	})

	t.Run("the engine cannot reach the database", func(t *testing.T) {
		t.Parallel()
		socket := filepath.Join(socketDir(t), "bot.sock")
		var asked string
		te := &toolresult.ToolError{Code: "UNAVAILABLE", Reason: "DATABASE_UNREACHABLE", Message: "The database relay does not answer."}
		serveEngine(t, socket, mcpserver.NewServer(mcpserver.Info{Version: "engine"}).WithAccessCheck(fakeAccess{err: te, asked: &asked}))
		_, err := shim.CheckAccess(t.Context(), socket, "")
		var got *toolresult.ToolError
		require.ErrorAs(t, err, &got)
		require.Equal(t, te.Reason, got.Reason)
		require.Equal(t, te.Message, got.Message)
		require.False(t, errors.Is(err, cli.ErrNoAccessCheck) || errors.Is(err, cli.ErrEngineNotRunning))
	})

	t.Run("no check served", func(t *testing.T) {
		t.Parallel()
		socket := filepath.Join(socketDir(t), "bot.sock")
		serveEngine(t, socket, mcpserver.NewServer(mcpserver.Info{Version: "engine"}))
		_, err := shim.CheckAccess(t.Context(), socket, "")
		require.ErrorIs(t, err, cli.ErrNoAccessCheck)
	})

	t.Run("another OS user's socket", func(t *testing.T) {
		t.Parallel()
		socket := filepath.Join(socketDir(t), "bot.sock")
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socket, Net: "unix"})
		require.NoError(t, err)
		cctx, cancel := context.WithCancel(t.Context())
		t.Cleanup(cancel)
		var asked string
		srv := mcpserver.NewServer(mcpserver.Info{Version: "engine"}).WithAccessCheck(fakeAccess{asked: &asked})
		go func() {
			_ = srv.ServeSocket(cctx, cctx, ln, func(*net.UnixConn) string { return "only the agent's OS user may use this socket" }, openGate{})
		}()
		_, err = shim.CheckAccess(t.Context(), socket, "")
		require.ErrorIs(t, err, cli.ErrNoAccessCheck)
		require.Empty(t, asked, "nothing was checked")
	})

	t.Run("no engine", func(t *testing.T) {
		t.Parallel()
		_, err := shim.CheckAccess(t.Context(), filepath.Join(socketDir(t), "bot.sock"), "")
		require.ErrorIs(t, err, cli.ErrEngineNotRunning)
	})
}
