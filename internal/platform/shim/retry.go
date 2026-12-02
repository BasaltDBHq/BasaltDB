package shim

import (
	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
)

// readOnlyTools are the tools that change nothing, so running one a second
// time is harmless: when the engine drops one mid-call (an upgrade restarted
// it), the shim sends it once more to the engine that comes back. Everything
// else (write, run_start, the revert tools) may have run and is never sent
// again.
var readOnlyTools = map[string]bool{
	guidance.ToolQuery:       true,
	guidance.ToolDescribe:    true,
	guidance.ToolListPending: true,
	guidance.ToolListRuns:    true,
	guidance.ToolRunHistory:  true,
	guidance.ToolStatus:      true,
}
