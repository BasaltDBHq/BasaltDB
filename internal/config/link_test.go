//go:build unix

package config_test

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/links"
)

// A setup cleared before its hold was collected stays as the agent's link,
// in the same write that clears it; a link must keep exactly one of its
// target and its address, or it is not kept.
func TestClearSetupKeepsTheLink(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "engine.json")
	_, err := config.UpsertAgentVault(path, config.Settings{SocketDir: "/run/basalt", OperatedBy: "AGENT", PagesURL: links.Portal}, pendingAgent("bot"))
	require.NoError(t, err)
	link := config.Link{
		SetupID: finishSetupID, ExpiresAt: "2026-11-13T10:00:00Z", Fingerprint: "a1b2 c3d4 e5f6 0718 293a",
		Target: &config.LinkAddress{Host: "db.example.com", Port: 5432, Database: "shop"},
	}
	var seen config.Setup
	cleared, err := config.ClearSetup(path, "bot", finishSetupID, func(s config.Setup) *config.Link { seen = s; return &link })
	require.NoError(t, err)
	require.True(t, cleared)
	require.Equal(t, finishSetupID, seen.SetupID, "the link is made from the setup it replaces")
	c, err := config.Load(path)
	require.NoError(t, err)
	require.Nil(t, c.Agents[0].Setup)
	require.Equal(t, &link, c.Agents[0].Link)

	both := link
	both.Address = both.Target
	_, err = config.UpsertAgentVault(path, config.Settings{}, pendingAgent("bot"))
	require.NoError(t, err)
	_, err = config.ClearSetup(path, "bot", finishSetupID, func(config.Setup) *config.Link { return &both })
	require.NoError(t, err)
	c, err = config.Load(path)
	require.NoError(t, err)
	require.Nil(t, c.Agents[0].Setup)
	require.Nil(t, c.Agents[0].Link, "a link with both a target and an address is not kept")
}
