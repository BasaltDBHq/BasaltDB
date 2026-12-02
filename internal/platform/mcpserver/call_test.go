package mcpserver_test

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
)

// Without OnPanic a tool's panic is not recovered: the process ends as it
// would with no hook.
func TestToolPanicIsNotRecoveredWithoutOnPanic(t *testing.T) {
	t.Parallel()
	boom := mcpserver.Tool{Name: "boom", Call: func(context.Context, json.RawMessage) (any, error) { panic("boom") }}
	require.Panics(t, func() { mcpserver.Call(context.Background(), boom, nil, nil, nil) })
}
