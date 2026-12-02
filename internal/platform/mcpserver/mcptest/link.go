package mcptest

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"strconv"

	"connectrpc.com/connect"

	agentlinkv1 "github.com/basaltdbhq/basaltdb/api/agentlink/proto/basalt/agentlink/v1"
	"github.com/basaltdbhq/basaltdb/api/agentlink/proto/basalt/agentlink/v1/agentlinkv1connect"
	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
)

// CallSocket calls tool with args (nil for none) on the engine's agent
// socket as basalt mcp does, and returns the result text and whether it is
// an error.
func CallSocket(ctx context.Context, socket, tool string, args any) (text string, isError bool, err error) {
	raw := []byte(`{}`)
	if args != nil {
		if raw, err = json.Marshal(args); err != nil {
			return "", false, err
		}
	}
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}}
	defer tr.CloseIdleConnections()
	req := connect.NewRequest(&agentlinkv1.CallToolRequest{Name: tool, ArgumentsJson: raw})
	req.Header().Set(mcpserver.HeaderShimProtocol, strconv.Itoa(mcpserver.ShimProtocol))
	resp, err := agentlinkv1connect.NewAgentLinkServiceClient(&http.Client{Transport: tr}, "http://basalt-engine").CallTool(ctx, req)
	if err != nil {
		return "", false, err
	}
	return resp.Msg.GetText(), resp.Msg.GetIsError(), nil
}
