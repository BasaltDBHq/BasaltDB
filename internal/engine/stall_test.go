//go:build linux || darwin

package engine_test

import (
	"bufio"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/api/agentlink/proto/basalt/agentlink/v1/agentlinkv1connect"
	"github.com/basaltdbhq/basaltdb/internal/engine"
)

// stall sends a call's headers that promise a body, and never the body.
func stall(t *testing.T, socket string) net.Conn {
	t.Helper()
	conn, err := net.Dial("unix", socket)
	require.NoError(t, err)
	t.Cleanup(func() { conn.Close() })
	_, err = conn.Write([]byte("POST " + agentlinkv1connect.AgentLinkServiceCallToolProcedure + " HTTP/1.1\r\n" +
		"Host: basalt\r\nContent-Type: application/proto\r\nContent-Length: 100\r\n\r\n"))
	require.NoError(t, err)
	return conn
}

// A peer that stalls mid-request does not hold the restart past its drain
// wait.
func TestAStalledPeerDoesNotHoldTheRestart(t *testing.T) {
	t.Parallel()
	socket := shortDir(t) + "/bot.sock"
	upgrade := make(chan struct{})
	old := startRestarting(t, socket, newRestartTools("old"), upgrade, time.Minute, 200*time.Millisecond)
	stall(t, socket)
	time.Sleep(50 * time.Millisecond)
	close(upgrade)
	require.ErrorIs(t, old.stopped(t), engine.ErrRestart)
}

// Another OS user's peer is refused before its body is read, so it cannot
// hold a connection open by never sending one.
func TestAnotherUsersPeerIsRefusedBeforeItsBody(t *testing.T) {
	t.Parallel()
	bot := agent("bot", shortDir(t), myUID()+1)
	startEngine(t, bot)
	conn := stall(t, bot.SocketPath)
	require.NoError(t, conn.SetReadDeadline(time.Now().Add(5*time.Second)))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	require.NoError(t, err)
	defer resp.Body.Close()
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	require.True(t, resp.Close, "the refused connection ends with the answer")
}
