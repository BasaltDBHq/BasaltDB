package mcpserver_test

import (
	"bytes"
	"context"
	"encoding/json"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
)

// serveLines hands lines to one LineSession and returns its answers in the
// order of the requests they answer.
func serveLines(t *testing.T, s *mcpserver.Server, lines ...string) []mcpserver.Response {
	t.Helper()
	var out bytes.Buffer
	ls := s.Lines(&out)
	for _, l := range lines {
		require.NoError(t, ls.ServeLine(context.Background(), []byte(l)))
	}
	require.NoError(t, ls.Close(context.Background()))
	return inRequestOrder(t, lines, out.Bytes())
}

func lineTool() mcpserver.Tool {
	return mcpserver.Tool{Name: "q", Call: func(context.Context, json.RawMessage) (any, error) {
		return map[string]string{"a": "b"}, nil
	}}
}

func TestALineSessionAnswersInitializeThenTools(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, lineTool())
	resps := serveLines(t, s,
		initializeAt("2025-06-18"),
		initialized,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list"}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"q"}}`,
		`{"jsonrpc":"2.0","id":4,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"c","version":"1"}}}`,
	)
	require.Len(t, resps, 4)
	require.NotNil(t, resps[3].Error, "one session: a second initialize is refused")
	require.Equal(t, "2025-06-18", resultMap(t, resps[0])["protocolVersion"])
	tools, ok := resultMap(t, resps[1])["tools"].([]any)
	require.True(t, ok)
	require.Len(t, tools, 1)
	text, isError := toolText(t, resultMap(t, resps[2]))
	require.False(t, isError)
	require.JSONEq(t, `{"a":"b"}`, text)
}

// The shim answers a call the engine could not take, after the client
// initialized with the engine: the session starts as if initialized.
func TestALineSessionServesACallWithoutInitialize(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, lineTool())
	resps := serveLines(t, s,
		`{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"q"}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"q"}}`,
	)
	require.Len(t, resps, 2)
	for _, r := range resps {
		text, isError := toolText(t, resultMap(t, r))
		require.False(t, isError)
		require.JSONEq(t, `{"a":"b"}`, text)
	}

	// A session whose first line is initialize answers the version asked.
	resps = serveLines(t, s, initializeAt("2025-06-18"))
	require.Equal(t, "2025-06-18", resultMap(t, resps[0])["protocolVersion"])
}

func TestALineSessionServesANewProtocolRequest(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, lineTool())
	resps := serveLines(t, s,
		`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"q","_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}`,
	)
	require.Len(t, resps, 1)
	res := resultMap(t, resps[0])
	text, isError := toolText(t, res)
	require.False(t, isError)
	require.JSONEq(t, `{"a":"b"}`, text)
	require.NotNil(t, res["_meta"], "a 2026-07-28 result carries the server's _meta: %v", res)
}

// gatedWriter holds every write until it is released.
type gatedWriter struct {
	release chan struct{}
	mu      sync.Mutex
	buf     bytes.Buffer
}

func (w *gatedWriter) Write(p []byte) (int, error) {
	<-w.release
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.Write(p)
}

func (w *gatedWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.buf.String()
}

func TestServeLineReturnsAfterItsAnswer(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, lineTool())
	out := &gatedWriter{release: make(chan struct{})}
	ls := s.Lines(out)
	t.Cleanup(func() { _ = ls.Close(context.Background()) })

	done := make(chan error, 1)
	go func() {
		done <- ls.ServeLine(context.Background(), []byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"q"}}`))
	}()
	select {
	case err := <-done:
		t.Fatalf("ServeLine returned before its answer was written: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(out.release)
	select {
	case err := <-done:
		require.NoError(t, err)
	case <-time.After(waitFor):
		t.Fatal("ServeLine did not return after its answer was written")
	}
	resps := inRequestOrder(t, []string{`{"id":7}`}, []byte(out.String()))
	require.Len(t, resps, 1)
	text, isError := toolText(t, resultMap(t, resps[0]))
	require.False(t, isError)
	require.JSONEq(t, `{"a":"b"}`, text)
}

func TestServeLineReturnsAtOnceForANotification(t *testing.T) {
	t.Parallel()
	s := mcpserver.NewServer(mcpserver.Info{Name: "basalt"}, lineTool())
	var out bytes.Buffer
	ls := s.Lines(&out)
	require.NoError(t, ls.ServeLine(context.Background(), []byte(initialized)))
	require.NoError(t, ls.ServeLine(context.Background(), []byte(`{"jsonrpc":"2.0","id":1,"method":"ping"}`)))
	require.NoError(t, ls.Close(context.Background()))
	require.Len(t, inRequestOrder(t, []string{`{"id":1}`}, out.Bytes()), 1)
}
