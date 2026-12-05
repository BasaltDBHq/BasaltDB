package pageserver_test

import (
	"context"
	"fmt"
	"log/slog"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	linksvc "github.com/basaltdbhq/basaltdb/internal/links"

	"github.com/basaltdbhq/basaltdb/internal/core/action"
	"github.com/basaltdbhq/basaltdb/internal/core/approval"
	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
	"github.com/basaltdbhq/basaltdb/internal/platform/pageserver"
)

// unreachableAgent is an agent whose database access was refused: every
// call fails as the database cannot be reached, whatever the id.
type unreachableAgent struct{ stubAgent }

func (a *unreachableAgent) ApprovalRequest(context.Context, uuid.UUID) (approval.Request, error) {
	return approval.Request{}, fmt.Errorf("dial: %w", action.ErrUnavailable)
}

func (a *unreachableAgent) RelayApproval(context.Context, approval.Response) (linksvc.Receipt, error) {
	return linksvc.Receipt{}, fmt.Errorf("dial: %w", action.ErrUnavailable)
}

func newFindServer(agents ...pageserver.Agent) *pageserver.Server {
	s := pageserver.New("http://localhost:1", slog.New(slog.DiscardHandler))
	for _, a := range agents {
		s.Add(a)
	}
	return s
}

// An agent that cannot reach its database does not answer for another
// agent's approval: the agent that holds it does, whichever comes first.
func TestFindSkipsAnAgentWhoseDatabaseIsUnreachable(t *testing.T) {
	t.Parallel()
	id := uuid.New()
	live := &stubAgent{known: id}
	s := newFindServer(&unreachableAgent{}, live)

	req, err := pageserver.Find(context.Background(), s, func(ctx context.Context, a pageserver.Agent) (approval.Request, error) {
		return a.ApprovalRequest(ctx, id)
	})
	require.NoError(t, err)
	require.Equal(t, id, req.ApprovalID)

	_, err = pageserver.Find(context.Background(), s, func(ctx context.Context, a pageserver.Agent) (linksvc.Receipt, error) {
		return a.RelayApproval(ctx, approval.Response{ApprovalID: id})
	})
	require.NoError(t, err)
	require.Len(t, live.relayed, 1)
}

// When no agent knows the id, the unreachable agent's failure is the
// answer, as it was before.
func TestFindAnswersUnreachableWhenNoOtherAgentKnowsTheID(t *testing.T) {
	t.Parallel()
	s := newFindServer(&unreachableAgent{}, &stubAgent{known: uuid.New()})

	_, err := pageserver.Find(context.Background(), s, func(ctx context.Context, a pageserver.Agent) (approval.Request, error) {
		return a.ApprovalRequest(ctx, uuid.New())
	})
	var te *toolresult.ToolError
	require.ErrorAs(t, err, &te)
	require.Equal(t, guidance.CodeUnavailable, te.Code)
	require.Equal(t, guidance.ReasonDatabaseUnreachable, te.Reason)
}

// Any other failure of the agent that knows the id still ends the search.
func TestFindStopsAtAnotherFailureOfTheOwningAgent(t *testing.T) {
	t.Parallel()
	id := uuid.New()
	owner := &stubAgent{known: id, err: &toolresult.ToolError{Code: guidance.CodeApprovalInvalid, Reason: guidance.ReasonAlreadyUsed, Message: "used"}}
	s := newFindServer(&unreachableAgent{}, owner)

	_, err := pageserver.Find(context.Background(), s, func(ctx context.Context, a pageserver.Agent) (approval.Request, error) {
		return a.ApprovalRequest(ctx, id)
	})
	var te *toolresult.ToolError
	require.ErrorAs(t, err, &te)
	require.Equal(t, guidance.CodeApprovalInvalid, te.Code)
}
