package handofffiles_test

import (
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/links"
	"github.com/basaltdbhq/basaltdb/internal/handoff/out/handofffiles"
)

const linkSetupID = "0193a4c2-7d1e-7c3a-9f00-0000000000e5"

func awaitingAgent() config.Agent {
	return config.Agent{
		Name: "bot", OSUser: "bot", Store: config.PostgresStore("/c/bot.url"),
		Setup: &config.Setup{
			SetupID: linkSetupID, Kind: "INSTALL", GuardVersion: 16, ExpiresAt: "2026-11-13T10:00:00Z",
			Code: "basalt-setup.1.abc.def", Fingerprint: "a1b2 c3d4 e5f6 0718 293a", AwaitingAddress: true,
		},
	}
}

// The person's Yes clears awaitingAddress and keeps the link in one write;
// the link loop reads it and deletes only the link of its own setup.
func TestConfirmSetupLinkingAndDropLink(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "engine.json")
	_, err := config.UpsertAgentVault(path, config.Settings{SocketDir: "/run/basalt", OperatedBy: "AGENT", PagesURL: links.Portal}, awaitingAgent())
	require.NoError(t, err)
	f := handofffiles.SetupFiles{ConfigPath: path, Agent: "bot", CredFile: "/c/bot.url"}
	link := config.Link{
		SetupID: linkSetupID, ExpiresAt: "2026-11-13T10:00:00Z", Fingerprint: "a1b2 c3d4 e5f6 0718 293a",
		Address: &config.LinkAddress{Host: "db.example.com", Port: 5432, Database: "app"},
	}
	require.NoError(t, f.ConfirmSetupLinking(linkSetupID, &link))
	s, ok, err := f.PendingSetup()
	require.NoError(t, err)
	require.True(t, ok)
	require.False(t, s.AwaitingAddress)
	e := handofffiles.EngineLinks{ConfigPath: path}
	agents, err := e.Agents()
	require.NoError(t, err)
	require.Equal(t, &link, agents[0].Link)
	require.NoError(t, e.DropLink("bot", "0193a4c2-7d1e-7c3a-9f00-0000000000ff"))
	agents, err = e.Agents()
	require.NoError(t, err)
	require.NotNil(t, agents[0].Link, "another setup's link is not this one")
	require.NoError(t, e.DropLink("bot", linkSetupID))
	agents, err = e.Agents()
	require.NoError(t, err)
	require.Nil(t, agents[0].Link)
}
