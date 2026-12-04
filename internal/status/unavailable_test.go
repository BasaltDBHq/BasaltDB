package status

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
)

// A page request that fails has no tool: its next steps build, and carry no
// CALL_TOOL step to repeat.
func TestUnavailableStepsForAPageFailureNameNoTool(t *testing.T) {
	t.Parallel()
	for _, reason := range []string{guidance.ReasonDatabaseUnreachable, guidance.ReasonTooManyConnections} {
		te := &toolresult.ToolError{Code: guidance.CodeUnavailable, Reason: reason}
		b := guidance.NewSteps()
		person := newService().UnavailableSteps(b, te, guidance.Failure{})
		steps, err := b.Build()
		require.NoError(t, err, reason)
		require.NotEmpty(t, person, reason)
		for _, s := range steps {
			require.NotEqual(t, toolresult.ActionCallTool, s.Action, reason)
		}
	}
	// A tool call keeps its repeat step.
	b := guidance.NewSteps()
	te := &toolresult.ToolError{Code: guidance.CodeUnavailable, Reason: guidance.ReasonDatabaseUnreachable}
	newService().UnavailableSteps(b, te, guidance.Failure{Tool: guidance.ToolQuery})
	steps, err := b.Build()
	require.NoError(t, err)
	require.Equal(t, guidance.ToolQuery, steps[0].Tool)
}
