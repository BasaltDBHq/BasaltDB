package app

import (
	"context"
	"net"

	"github.com/basaltdbhq/basaltdb/internal/engine"
	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
)

// mcpServer is an agent's tool server as the engine serves it.
type mcpServer struct{ *mcpserver.Server }

func (s mcpServer) ServeSocket(ctx, draining context.Context, ln *net.UnixListener, peer func(*net.UnixConn) string, gate engine.Gate) error {
	return s.Server.ServeSocket(ctx, draining, ln, peer, gate)
}
