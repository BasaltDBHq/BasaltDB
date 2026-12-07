package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/channel"
	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant/relaygranttest"
	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
	"github.com/basaltdbhq/basaltdb/internal/handoff"
	"github.com/basaltdbhq/basaltdb/internal/handoff/out/handofffiles"
)

// goneRoleServer is a stand-in Postgres whose every login is refused with
// SQLSTATE 28000, as a database answers once the agent's role is gone.
func goneRoleServer(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			b := pgproto3.NewBackend(conn, conn)
			if _, err := b.ReceiveStartupMessage(); err == nil {
				b.Send(&pgproto3.ErrorResponse{Severity: "FATAL", Code: "28000", Message: `role "bot" does not exist`})
				_ = b.Flush()
			}
			_ = conn.Close()
		}
	}()
	addr, ok := ln.Addr().(*net.TCPAddr)
	require.True(t, ok)
	return addr.Port
}

// A removal on the connect page ends the access, so a direct agent may be
// stopped before its engine collects the removal: the removal hand-off's
// login is exempt, so it still sees the role is gone and the engine
// removes itself. The agent's own connections stay stopped.
func TestAStoppedDirectAgentStillConfirmsItsRemoval(t *testing.T) {
	t.Parallel()
	keys, err := channel.GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	port := goneRoleServer(t)
	dir := t.TempDir()
	c := relaygranttest.Direct(keys.EngineID(), "127.0.0.1", port)
	require.NoError(t, handofffiles.GrantFile{Dir: dir, Agent: "bot"}.Save(relaygrant.Stored{Token: relaygranttest.Token(t, c), Refused: handoff.RefusedRevoked}))
	cfg := config.Config{OperatedBy: "AGENT", Agents: []config.Agent{{Name: "bot"}}}
	env := agentEnv{keys: keys, cfg: cfg, grants: openRelayGrants(cfg, dir, keys, false, nil, nil, false, slog.New(slog.DiscardHandler))}
	dsn := fmt.Sprintf("host=127.0.0.1 port=%d user=bot password=stand-in dbname=app sslmode=disable connect_timeout=2", port)
	read := func() (string, error) { return dsn, nil }

	require.ErrorIs(t, removalLogin(env, "bot", read)(context.Background()), handoff.ErrLoginRefused, "the role is gone")

	err = freshLogin(context.Background(), dsn, env.agentRelay("bot"))
	var te *toolresult.ToolError
	require.True(t, errors.As(err, &te), "the agent itself stays stopped")
	require.Equal(t, guidance.ReasonAccessRevoked, te.Reason)
}
