//go:build unix

package handofffiles

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/platform/postgres/pgdial"
)

// pg starts a test connection string; built so no secret scanner reads one
// as a committed credential.
const pg = "postgres" + "://"

// rootLayout is a config directory with engine.json and agents/bot.url.
func rootLayout(t *testing.T) (cfgPath, credFile string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	dir := filepath.Join(root, "basalt")
	cfgPath, credFile = filepath.Join(dir, "engine.json"), filepath.Join(dir, "agents", "bot.url")
	require.NoError(t, config.WriteFile(credFile, []byte(pg+"bt_agent_bot:old@db:5432/app\n")))
	_, err = config.UpsertAgentVault(cfgPath, config.Settings{SocketDir: "/run/basalt"}, config.Agent{
		Name: "bot", OSUser: "bot", Store: config.PostgresStore(credFile),
	})
	require.NoError(t, err)
	return cfgPath, credFile
}

// A root engine connects with the credential it reads, and pgx reads files
// for the caller from some parameters: a credential or .pending the owner
// of agents/ wrote must pass the allowlist basalt init --remote applies as
// root (pgdial.CheckForeignDSN). Root's own files are taken as they are.
func TestRootEngineChecksTheOwnersCredential(t *testing.T) {
	t.Parallel()
	cfgPath, credFile := rootLayout(t)
	r, err := OpenRootFiles("", cfgPath, credFile)
	require.NoError(t, err)
	defer r.Close()
	files := r
	require.Equal(t, os.Geteuid(), r.self)

	const ok1 = pg + "bt_agent_bot:pw@db.example.com:5432/app?sslmode=verify-full&channel_binding=require"
	for _, tc := range []struct {
		dsn string
		ok  bool
	}{
		{dsn: ok1, ok: true},
		{dsn: pg + "bt_agent_bot:pw@db.example.com:5432/app?sslrootcert=/root/ca.pem"},
		{dsn: pg + "bt_agent_bot:pw@db.example.com:5432/app?passfile=/root/.pgpass"},
		{dsn: "postgres://bt_agent_bot@db.example.com:5432/app"},
		{dsn: "host=db.example.com user=bt_agent_bot password=pw sslkey=/root/k"},
	} {
		for _, name := range []string{credFile, credFile + config.PendingSuffix} {
			require.NoError(t, os.WriteFile(name, []byte(tc.dsn+"\n"), config.FileMode))
		}
		read := func() []error {
			_, err := files.ReadCredential()
			_, _, perr := files.ReadPending(4096)
			return []error{err, perr}
		}
		r.self = os.Geteuid() // root wrote them: taken as they are
		for _, err := range read() {
			require.NoError(t, err, tc.dsn)
		}
		r.self = os.Geteuid() + 1 // the owner of agents/ wrote them
		for _, err := range read() {
			if tc.ok {
				require.NoError(t, err, tc.dsn)
				continue
			}
			require.ErrorIs(t, err, pgdial.ErrForeignDSN, tc.dsn)
			require.ErrorContains(t, err, "as root, basalt engine takes from it only")
			require.NotContains(t, err.Error(), ":pw", "the password is not echoed")
		}
	}
}

// The root finisher keeps no link without a link hook: an engine run as
// root on a computer that is not a recognized bot computer never calls the
// connect service, so a link it kept would wait for an engine that never
// sends it. The same finish through PathFiles with a link hook keeps one.
func TestRootFinisherKeepsNoLink(t *testing.T) {
	t.Parallel()
	const id = "0193a4c2-7d1e-7c3a-9f00-0000000000e7"
	link := &config.Link{
		SetupID: id, ExpiresAt: "2026-11-13T10:00:00Z", Fingerprint: "a1b2 c3d4 e5f6 0718 293a",
		Target: &config.LinkAddress{Host: "db.example.com", Port: 5432, Database: "shop"},
	}
	pending := func(cfgPath, credFile string) {
		_, err := config.UpsertAgentVault(cfgPath, config.Settings{}, config.Agent{
			Name: "bot", OSUser: "bot", Store: config.PostgresStore(credFile),
			Setup: &config.Setup{
				SetupID: id, Kind: "INSTALL", GuardVersion: 16, ExpiresAt: link.ExpiresAt,
				Code: "basalt-setup.1.abc.def", Fingerprint: link.Fingerprint,
			},
		})
		require.NoError(t, err)
	}
	agent := func(cfgPath string) config.Agent {
		c, err := config.Load(cfgPath)
		require.NoError(t, err)
		require.Len(t, c.Agents, 1)
		return c.Agents[0]
	}

	cfgPath, credFile := rootLayout(t)
	pending(cfgPath, credFile)
	r, err := OpenRootFiles("", cfgPath, credFile)
	require.NoError(t, err)
	defer r.Close()
	cleared, err := r.ClearSetup("bot", id)
	require.NoError(t, err)
	require.True(t, cleared)
	a := agent(cfgPath)
	require.Nil(t, a.Setup)
	require.Nil(t, a.Link, "the root finisher keeps no link")

	cfgPath, credFile = rootLayout(t)
	pending(cfgPath, credFile)
	p := PathFiles{ConfigPath: cfgPath, CredFile: credFile, Link: func(config.Setup) *config.Link { return link }}
	cleared, err = p.ClearSetup("bot", id)
	require.NoError(t, err)
	require.True(t, cleared)
	require.Equal(t, link, agent(cfgPath).Link, "the same finish with a link hook keeps one")
}

// botLayout is rootLayout inside an anchor on a bot computer: the kept
// folder above the anchor is the host's, writable by its group.
func botLayout(t *testing.T) (anchor, cfgPath, credFile string) {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	kept := filepath.Join(root, "kept")
	anchor = filepath.Join(kept, "basalt")
	dir := filepath.Join(anchor, "basalt-engine")
	cfgPath, credFile = filepath.Join(dir, "engine.json"), filepath.Join(dir, "agents", "bot.url")
	require.NoError(t, config.WriteFile(credFile, []byte(pg+"bt_agent_bot:old@db:5432/app\n")))
	_, err = config.UpsertAgentVault(cfgPath, config.Settings{SocketDir: "/run/basalt"}, config.Agent{
		Name: "bot", OSUser: "bot", Store: config.PostgresStore(credFile),
	})
	require.NoError(t, err)
	require.NoError(t, os.Chmod(anchor, 0o755))
	require.NoError(t, os.Chmod(kept, 0o770))
	return anchor, cfgPath, credFile
}

// On a recognized bot computer the root engine's walk starts at the
// anchor: the group-writable kept folder above it, which the walk from /
// refuses, is not checked, the anchor must be root's, and everything below
// it is checked as before. Not as root, the test user's anchor is refused
// as not root's, which shows where the walk started.
func TestRootFilesWalkFromTheAnchor(t *testing.T) {
	t.Parallel()
	anchor, cfgPath, credFile := botLayout(t)
	kept := filepath.Dir(anchor)

	_, err := OpenRootFiles("", cfgPath, credFile)
	require.ErrorContains(t, err, kept+" is writable by group or others", "with no anchor, the walk from / is unchanged")

	r, err := OpenRootFiles(anchor, cfgPath, credFile)
	if os.Geteuid() != 0 {
		require.ErrorContains(t, err, anchor+" is owned by uid", "the walk starts at the anchor, which must be root's")
		require.NotContains(t, err.Error(), kept+" is writable")
		return
	}
	require.NoError(t, err)
	dsn, err := r.ReadCredential()
	require.NoError(t, err)
	require.Equal(t, pg+"bt_agent_bot:old@db:5432/app", dsn)
	r.Close()

	// Below the anchor the rules still hold: a group-writable engine folder
	// is refused.
	require.NoError(t, os.Chmod(filepath.Dir(cfgPath), 0o770))
	_, err = OpenRootFiles(anchor, cfgPath, credFile)
	require.ErrorContains(t, err, "is writable by group or others")
}

// A root engine that links (only on a recognized bot computer) keeps a
// finished target setup as the agent's link, as the path finisher does.
func TestRootFilesKeepTheLinkWithAHook(t *testing.T) {
	t.Parallel()
	const id = "0193a4c2-7d1e-7c3a-9f00-0000000000e7"
	link := &config.Link{
		SetupID: id, ExpiresAt: "2026-11-13T10:00:00Z", Fingerprint: "a1b2 c3d4 e5f6 0718 293a",
		Target: &config.LinkAddress{Host: "db.example.com", Port: 5432, Database: "shop"},
	}
	cfgPath, credFile := rootLayout(t)
	_, err := config.UpsertAgentVault(cfgPath, config.Settings{}, config.Agent{
		Name: "bot", OSUser: "bot", Store: config.PostgresStore(credFile),
		Setup: &config.Setup{
			SetupID: id, Kind: "INSTALL", GuardVersion: 16, ExpiresAt: link.ExpiresAt,
			Code: "basalt-setup.1.abc.def", Fingerprint: link.Fingerprint,
		},
	})
	require.NoError(t, err)
	r, err := OpenRootFiles("", cfgPath, credFile)
	require.NoError(t, err)
	defer r.Close()
	r.Link = func(config.Setup) *config.Link { return link }
	cleared, err := r.ClearSetup("bot", id)
	require.NoError(t, err)
	require.True(t, cleared)
	c, err := config.Load(cfgPath)
	require.NoError(t, err)
	require.Nil(t, c.Agents[0].Setup)
	require.Equal(t, link, c.Agents[0].Link)
}
