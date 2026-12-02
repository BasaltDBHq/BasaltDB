package statusmcp

import (
	"encoding/json"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
	"github.com/basaltdbhq/basaltdb/internal/engine"
	"github.com/basaltdbhq/basaltdb/internal/platform/osservice"
)

// A call the engine took and never answered is answered with an error,
// never run again: UNAVAILABLE ENGINE_UNREACHABLE with its steps.
func TestAbandonedNeverRunsTheCallAgain(t *testing.T) {
	t.Parallel()
	down := EngineDown{Host: testEngineHost(), Name: "bot", Commands: newCommands(t, ""), Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return statusNow }}
	var te toolresult.ToolError
	require.NoError(t, json.Unmarshal([]byte(down.AbandonedText("write")), &te))
	require.Equal(t, guidance.CodeUnavailable, te.Code)
	require.Equal(t, guidance.ReasonEngineUnreachable, te.Reason)
	require.Contains(t, te.Message, engine.AbandonedMessage)
}

// basalt mcp given a socket whose name is no agent name keeps that name and
// builds its commands for the fallback agent; a missing config is kept as
// the error status reports.
func TestLoadEngineDownFallsBackToAnAgentName(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "engine.json")
	down, err := LoadEngineDown("not an agent!", path, osservice.Manager(), testEngineHost(), slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	require.Equal(t, "not an agent!", down.Name)
	require.Equal(t, fallbackAgentName, down.Commands.AgentName())
	require.Nil(t, down.Config)
	require.Error(t, down.ConfigErr)

	_, err = LoadEngineDown("bot", "relative/engine.json", osservice.Manager(), testEngineHost(), slog.New(slog.DiscardHandler))
	require.ErrorContains(t, err, "must be absolute")
}
