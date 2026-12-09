package shim

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"connectrpc.com/connect"

	agentlinkv1 "github.com/basaltdbhq/basaltdb/api/agentlink/proto/basalt/agentlink/v1"
	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
	"github.com/basaltdbhq/basaltdb/internal/platform/cli"
	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
)

// CheckAccess asks the engine at the agent's socket socketPath to check the
// access's role for basalt init --remote (CONTRACT.md, Setup, basalt init
// --remote), with the pending setup setupID ("" when none). Its errors: one
// that wraps cli.ErrEngineNotRunning or cli.ErrNoAccessCheck, or the engine's
// *toolresult.ToolError when it could not reach the database.
func CheckAccess(ctx context.Context, socketPath, setupID string) (mcpserver.Access, error) {
	resp, err := newLinkClient(socketPath).CheckAccess(ctx, connect.NewRequest(&agentlinkv1.CheckAccessRequest{SetupId: setupID}))
	switch {
	case err == nil:
		m := resp.Msg
		return mcpserver.Access{Login: m.GetLogin(), GuardVersion: int(m.GetGuardVersion()), SetupRecorded: m.GetSetupRecorded()}, nil
	case !connect.IsWireError(err):
		if ctx.Err() != nil {
			return mcpserver.Access{}, ctx.Err()
		}
		return mcpserver.Access{}, fmt.Errorf("%w: %w", cli.ErrEngineNotRunning, err)
	}
	if te := accessToolError(err); te != nil {
		return mcpserver.Access{}, te
	}
	return mcpserver.Access{}, fmt.Errorf("%w: %s", cli.ErrNoAccessCheck, connectMessage(err))
}

// accessToolError is the tool error a FailedPrecondition answer carries as
// its detail, nil when it carries none.
func accessToolError(err error) *toolresult.ToolError {
	var ce *connect.Error
	if !errors.As(err, &ce) || ce.Code() != connect.CodeFailedPrecondition {
		return nil
	}
	for _, d := range ce.Details() {
		v, derr := d.Value()
		if derr != nil {
			continue
		}
		if m, ok := v.(*agentlinkv1.ToolError); ok {
			var te toolresult.ToolError
			if json.Unmarshal(m.GetJson(), &te) == nil && te.Code != "" {
				return &te
			}
		}
	}
	return nil
}
