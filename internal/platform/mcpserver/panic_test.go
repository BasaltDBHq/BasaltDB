package mcpserver_test

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	mcpcontract "github.com/basaltdbhq/basaltdb/api/mcp"
	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
	"github.com/basaltdbhq/basaltdb/internal/testkit/stepcatalogtest"
)

const callBoom = `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"boom","arguments":{}}}`

func boomTool() mcpserver.Tool {
	return mcpserver.Tool{Name: "boom", Call: func(context.Context, json.RawMessage) (any, error) {
		panic("row value: alice@example.com")
	}}
}

// TestToolPanicEndsTheCallNotTheEngine: with OnPanic set, a tool that panics
// answers INTERNAL, tells the person which report to read, and the server
// goes on serving; the answer carries nothing the panic carried.
func TestToolPanicEndsTheCallNotTheEngine(t *testing.T) {
	t.Parallel()
	var gotTool string
	var gotValue any
	var gotStack []byte
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt", Version: "1", OnPanic: func(tool string, v any, stack []byte) (string, string) {
		gotTool, gotValue, gotStack = tool, v, stack
		return "error-id-1", "report-id-1"
	}}, boomTool())
	resps := session(t, s, callBoom, `{"jsonrpc":"2.0","id":2,"method":"ping"}`)
	require.Len(t, resps, 2, "the server answered the next request")

	text, isError := toolText(t, resps[0].Result)
	require.True(t, isError)
	require.Equal(t, "boom", gotTool)
	require.Contains(t, gotValue, "alice@example.com")
	require.Contains(t, string(gotStack), "boomTool")

	require.NotContains(t, text, "alice@example.com")
	var te toolresult.ToolError
	require.NoError(t, json.Unmarshal([]byte(text), &te))
	require.Equal(t, "INTERNAL", te.Code)
	require.Contains(t, te.PersonMessage, "report-id-1")
	require.Contains(t, te.PersonMessage, "status tool")
	require.NotContains(t, te.PersonMessage, "basalt crash")
	require.Equal(t, "error-id-1", te.ErrorID)
	stepcatalogtest.RequireObeysCatalog(t, stepcatalogtest.Case{Tool: "boom"}, &te, mcpcontract.OperatedByPerson)
}

func TestToolPanicWithoutAReportStillAnswersInternal(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt", Version: "1", OnPanic: func(string, any, []byte) (string, string) { return "error-id-2", "" }}, boomTool())
	text, isError := toolText(t, session(t, s, callBoom)[0].Result)
	require.True(t, isError)
	var te toolresult.ToolError
	require.NoError(t, json.Unmarshal([]byte(text), &te))
	require.Equal(t, "INTERNAL", te.Code)
	require.Contains(t, te.PersonMessage, "could not save a crash report")
	require.Equal(t, "error-id-2", te.ErrorID)
	stepcatalogtest.RequireObeysCatalog(t, stepcatalogtest.Case{Tool: "boom"}, &te, mcpcontract.OperatedByPerson)
}

// TestToolPanicIsNotRecoveredWithoutOnPanic: no hook, no change in
// behavior: the panic ends the process. The tool runs on a goroutine of the
// SDK, so the test runs the server in a child process.
func TestToolPanicIsNotRecoveredWithoutOnPanic(t *testing.T) {
	t.Parallel()
	if os.Getenv("MCPSERVER_PANIC_CHILD") == "1" {
		s := mcpserver.NewServer(mcpserver.Info{Name: "basalt", Version: "1"}, boomTool())
		_ = s.Serve(context.Background(), strings.NewReader(initialize+"\n"+initialized+"\n"+callBoom+"\n"), io.Discard)
		return
	}
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestToolPanicIsNotRecoveredWithoutOnPanic$")
	cmd.Env = append(os.Environ(), "MCPSERVER_PANIC_CHILD=1")
	out, err := cmd.CombinedOutput()
	require.Error(t, err, "the panic ends the process: %s", out)
	require.Contains(t, string(out), "panic: row value")
}
