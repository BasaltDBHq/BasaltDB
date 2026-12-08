//go:build unix

package app

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
	"github.com/basaltdbhq/basaltdb/internal/handoff"
	"github.com/basaltdbhq/basaltdb/internal/platform/cli"
	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
	"github.com/basaltdbhq/basaltdb/internal/platform/postgres/guard"
	postgres "github.com/basaltdbhq/basaltdb/internal/platform/postgres/store"
	"github.com/basaltdbhq/basaltdb/internal/setup"
	"github.com/basaltdbhq/basaltdb/internal/setup/in/setupcli"
)

// relayOnlyLogin is a bot's computer with web-only egress: the direct dial
// of the database never gets through (the proxy's fake address refuses
// TLS), as on the bot computers the database relay is for.
func relayOnlyLogin(dialed *[]string) func(context.Context, string) (cli.AgentConn, error) {
	return func(_ context.Context, dsn string) (cli.AgentConn, error) {
		*dialed = append(*dialed, dsn)
		return nil, errors.New("cannot reach the database to check the access's role (nothing changed): connect: tls error: server refused TLS connection")
	}
}

// engineRun is one basalt init --remote for the installed bot at cfg on a
// relay-only network, the running engine answering check.
type engineRun struct {
	res    setup.RemoteInitResult
	err    error
	stderr string
	dialed []string
	asked  []string
}

func runWithEngine(t *testing.T, cfg string, check func(setupID string) (cli.AccessCheck, error)) engineRun {
	t.Helper()
	var stdout, stderr bytes.Buffer
	var out engineRun
	c := noDB(t).io(&stdout, &stderr)
	c.AgentLogin = relayOnlyLogin(&out.dialed)
	c.CheckAccess = func(_ context.Context, socket, setupID string) (cli.AccessCheck, error) {
		out.asked = append(out.asked, socket)
		return check(setupID)
	}
	out.res, out.err = setupcli.InitRemote(c, setupHost{}, takePathFlags(c, runInit, []string{"--remote", "--config", cfg, "--agent", "bot"}))
	out.stderr = stderr.String()
	return out
}

// installedBot is a bot set up through the database relay: its credential
// names Supabase's pooler, and no setup is pending.
func installedBot(t *testing.T) (cfg, credFile string) {
	t.Helper()
	cfg = withState(t, tempConfig(t))
	installedAgent(t, noDB(t), cfg, supabaseDSN(t))
	c, err := config.Load(cfg)
	require.NoError(t, err)
	return cfg, c.Agents[0].Store.CredentialFile
}

func decoded(t *testing.T, code string) setupcode.Payload {
	t.Helper()
	p, err := setupcode.Decode(code)
	require.NoError(t, err)
	return p
}

// On a relay-only network init asks the running engine to check the
// access's role, and makes the code from its answer: an AGENT code that
// changes nothing to add a resource, an UPGRADE code for an older guard,
// and an AGENT code with a new password when the database refuses the
// credential. init never dials the database itself.
func TestInitRemoteChecksTheAccessThroughTheEngine(t *testing.T) {
	t.Parallel()
	latest := guard.LatestVersion()

	t.Run("add a resource", func(t *testing.T) {
		t.Parallel()
		cfg, credFile := installedBot(t)
		r := runWithEngine(t, cfg, func(id string) (cli.AccessCheck, error) {
			require.Empty(t, id, "no setup is pending")
			return cli.AccessCheck{Login: "OWN", GuardVersion: latest}, nil
		})
		require.NoError(t, r.err, r.stderr)
		require.Empty(t, r.dialed, "init does not dial the database")
		require.Len(t, r.asked, 1, "one check, on the bot's socket")
		p := decoded(t, r.res.Code)
		require.Equal(t, setupcode.KindAgent, p.Kind)
		require.False(t, p.HasVerifier(), "no new password")
		require.NoFileExists(t, credFile+config.PendingSuffix)
	})

	t.Run("upgrade", func(t *testing.T) {
		t.Parallel()
		cfg, _ := installedBot(t)
		r := runWithEngine(t, cfg, func(string) (cli.AccessCheck, error) {
			return cli.AccessCheck{Login: "OWN", GuardVersion: latest - 1}, nil
		})
		require.NoError(t, r.err, r.stderr)
		require.Empty(t, r.dialed)
		p := decoded(t, r.res.Code)
		require.Equal(t, setupcode.KindUpgrade, p.Kind)
		require.Equal(t, latest-1, p.Guard.From)
	})

	t.Run("rotate", func(t *testing.T) {
		t.Parallel()
		cfg, credFile := installedBot(t)
		r := runWithEngine(t, cfg, func(string) (cli.AccessCheck, error) {
			return cli.AccessCheck{Login: "REFUSED"}, nil
		})
		require.NoError(t, r.err, r.stderr)
		require.Empty(t, r.dialed)
		p := decoded(t, r.res.Code)
		require.Equal(t, setupcode.KindAgent, p.Kind)
		require.True(t, p.HasVerifier(), "a new password")
		require.FileExists(t, credFile+config.PendingSuffix, "the new password waits in .pending")
	})
}

// A .pending credential the engine logs in with, for a recorded setup, is
// moved over the credential file, as a direct login moves it.
func TestInitRemotePromotesThePendingCredentialTheEngineLogsInWith(t *testing.T) {
	t.Parallel()
	cfg, credFile := pendingAgent(t)
	pending, err := os.ReadFile(credFile + config.PendingSuffix)
	require.NoError(t, err)
	r := runWithEngine(t, cfg, func(id string) (cli.AccessCheck, error) {
		require.NotEmpty(t, id, "the pending setup is asked about")
		return cli.AccessCheck{Login: "PENDING", GuardVersion: guard.LatestVersion(), SetupRecorded: true}, nil
	})
	require.NoError(t, r.err, r.stderr)
	require.Empty(t, r.dialed)
	require.NoFileExists(t, credFile+config.PendingSuffix)
	got, err := os.ReadFile(credFile)
	require.NoError(t, err)
	require.Equal(t, string(pending), string(got))
}

// When no path reaches the database (the engine cannot, and neither can a
// direct dial), init changes nothing and its error carries the code and the
// next steps an agent follows.
func TestInitRemoteUnreachableCarriesACodeAndNextSteps(t *testing.T) {
	t.Parallel()
	for name, check := range map[string]func(string) (cli.AccessCheck, error){
		"the engine cannot reach it": func(string) (cli.AccessCheck, error) {
			return cli.AccessCheck{}, &toolresult.ToolError{Code: "UNAVAILABLE", Reason: "DATABASE_UNREACHABLE", Message: "The database relay does not answer."}
		},
		"no engine runs": func(string) (cli.AccessCheck, error) {
			return cli.AccessCheck{}, fmt.Errorf("%w: dial unix: no such file", cli.ErrEngineNotRunning)
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			cfg, credFile := installedBot(t)
			before, err := os.ReadFile(cfg)
			require.NoError(t, err)
			r := runWithEngine(t, cfg, check)
			var reach *setup.ReachError
			require.ErrorAs(t, r.err, &reach)
			require.Equal(t, setup.CodeDatabaseUnreachable, reach.Code())
			require.NotEmpty(t, r.dialed, "the direct dial is the last path")
			msg := r.err.Error()
			for _, want := range []string{
				"cannot reach the database to check the access's role (nothing changed)",
				"code: DATABASE_UNREACHABLE",
				"next steps:",
				"1. AGENT CALL_TOOL status: ",
				"2. AGENT ASK_PERSON: ",
				"3. AGENT END_TURN: ",
			} {
				require.Contains(t, msg, want)
			}
			if name == "the engine cannot reach it" {
				require.Contains(t, msg, "The database relay does not answer.")
			}
			after, err := os.ReadFile(cfg)
			require.NoError(t, err)
			require.Equal(t, string(before), string(after), "nothing changed")
			require.NoFileExists(t, credFile+config.PendingSuffix)

			var stdout, stderr bytes.Buffer
			c := noDB(t).io(&stdout, &stderr)
			require.Equal(t, cli.ExitError, c.Fail(r.err))
			require.Contains(t, stderr.String(), "\n  code: DATABASE_UNREACHABLE\n")
		})
	}
}

// With no engine running, init starts it as basalt mcp does and asks it.
func TestInitRemoteStartsTheEngineToAskIt(t *testing.T) {
	t.Parallel()
	cfg, _ := installedBot(t)
	var stdout, stderr bytes.Buffer
	var dialed []string
	started := 0
	c := noDB(t).io(&stdout, &stderr)
	c.AgentLogin = relayOnlyLogin(&dialed)
	c.CheckAccess = func(context.Context, string, string) (cli.AccessCheck, error) {
		if started == 0 {
			return cli.AccessCheck{}, cli.ErrEngineNotRunning
		}
		return cli.AccessCheck{Login: "OWN", GuardVersion: guard.LatestVersion()}, nil
	}
	c.StartEngine = func(_ context.Context, configPath, _ string, got *config.Config) error {
		started++
		require.Equal(t, cfg, configPath)
		require.Len(t, got.Agents, 1)
		return nil
	}
	res, err := setupcli.InitRemote(c, setupHost{}, takePathFlags(c, runInit, []string{"--remote", "--config", cfg, "--agent", "bot"}))
	require.NoError(t, err, stderr.String())
	require.Equal(t, 1, started)
	require.Empty(t, dialed)
	require.Equal(t, setupcode.KindAgent, decoded(t, res.Code).Kind)
}

// serveAccessCheck serves the bot's socket of the config at cfg as the
// engine does, with the access check on a pool to the database at dsn (no
// relay: the stand-in database below decides the answer).
func serveAccessCheck(t *testing.T, cfg, dsn string) {
	t.Helper()
	dir, err := os.MkdirTemp("", "bacc") // short: Unix socket paths
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	editConfig(t, cfg, func(c *config.Config) { c.SocketDir = dir })
	c, err := config.Load(cfg)
	require.NoError(t, err)
	pool, _, err := postgres.NewSwitchablePool(t.Context(), dsn, 1, nil)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	check := accessServer{handoff.AccessCheck{Own: postgres.Probe{Q: pool, Migrations: guard.Migrations()}}}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: c.SocketPath("bot"), Net: "unix"})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv := mcpserver.NewServer(mcpserver.Info{Version: "engine"}).WithAccessCheck(check)
	go func() { _ = srv.ServeSocket(ctx, ctx, ln, func(*net.UnixConn) string { return "" }, openLinkGate{}) }()
}

// standInDSN is the engine's credential for the stand-in database on port.
func standInDSN(port int) string {
	return fmt.Sprintf("host=127.0.0.1 port=%d user=bot password=stand-in dbname=app sslmode=disable connect_timeout=2", port)
}

type openLinkGate struct{}

func (openLinkGate) Begin() bool { return true }
func (openLinkGate) End()        {}

// The engine's side over its real socket: init's check reaches the agent's
// socket, the engine logs in on its own pool, and init makes the code from
// that, while init's own dial of the database never gets through. A
// database that refuses the engine's credential is a new password; one the
// engine cannot reach either is the coded error, with the engine's words.
func TestInitRemoteAsksTheEnginesSocket(t *testing.T) {
	t.Parallel()

	t.Run("the database refuses the credential", func(t *testing.T) {
		t.Parallel()
		cfg, credFile := installedBot(t)
		port := goneRoleServer(t)
		serveAccessCheck(t, cfg, standInDSN(port))
		var stdout, stderr bytes.Buffer
		var dialed []string
		c := noDB(t).io(&stdout, &stderr)
		c.AgentLogin = relayOnlyLogin(&dialed)
		res, err := setupcli.InitRemote(c, setupHost{}, takePathFlags(c, runInit, []string{"--remote", "--config", cfg, "--agent", "bot"}))
		require.NoError(t, err, stderr.String())
		require.Empty(t, dialed, "the engine answered: init dials nothing")
		p := decoded(t, res.Code)
		require.Equal(t, setupcode.KindAgent, p.Kind)
		require.True(t, p.HasVerifier(), "a new password")
		require.FileExists(t, credFile+config.PendingSuffix)
	})

	t.Run("no path reaches the database", func(t *testing.T) {
		t.Parallel()
		cfg, _ := installedBot(t)
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		addr, ok := ln.Addr().(*net.TCPAddr)
		require.True(t, ok)
		require.NoError(t, ln.Close()) // nothing listens there
		serveAccessCheck(t, cfg, standInDSN(addr.Port))
		var stdout, stderr bytes.Buffer
		var dialed []string
		c := noDB(t).io(&stdout, &stderr)
		c.AgentLogin = relayOnlyLogin(&dialed)
		_, err = setupcli.InitRemote(c, setupHost{}, takePathFlags(c, runInit, []string{"--remote", "--config", cfg, "--agent", "bot"}))
		var reach *setup.ReachError
		require.ErrorAs(t, err, &reach)
		require.NotEmpty(t, dialed, "the direct dial is the last path")
		require.Contains(t, err.Error(), "the engine could not reach it either")
		require.Contains(t, err.Error(), "code: DATABASE_UNREACHABLE")
	})
}

// The engine checks its own credential, so a credential file for another
// role than the newest (.pending) one is not the engine's to answer for:
// init does not ask it, and only .pending logs in, directly.
func TestInitRemoteDoesNotAskTheEngineAboutAnotherRole(t *testing.T) {
	t.Parallel()
	cfg, credFile := pendingAgent(t)
	require.NoError(t, config.WriteFile(credFile,
		[]byte(agentDSN(t, "postgres://postgres@db.example.com:5432/app", "other", "bot", botPassword)+"\n")))
	var stdout, stderr bytes.Buffer
	var dialed []string
	asked := 0
	c := noDB(t).io(&stdout, &stderr)
	c.CheckAccess = func(context.Context, string, string) (cli.AccessCheck, error) {
		asked++
		return cli.AccessCheck{Login: "OWN", GuardVersion: guard.LatestVersion()}, nil
	}
	c.AgentLogin = func(_ context.Context, dsn string) (cli.AgentConn, error) {
		dialed = append(dialed, dsn)
		return nil, handoff.ErrLoginRefused
	}
	_, err := setupcli.InitRemote(c, setupHost{}, takePathFlags(c, runInit, []string{"--remote", "--config", cfg, "--agent", "bot"}))
	require.NoError(t, err, stderr.String())
	require.Zero(t, asked, "the engine is not asked")
	pending, err := os.ReadFile(credFile + config.PendingSuffix)
	require.NoError(t, err)
	require.Equal(t, []string{string(bytes.TrimSpace(pending))}, dialed, "only .pending logs in")
}

// An access ended in the BasaltVault account stops the agent, and status
// sends the agent to basalt init --remote for a new link: init takes the
// engine's ACCESS_REVOKED as a role that cannot log in and makes the new
// code, with no direct login and no unreachable error.
func TestInitRemoteMakesANewLinkForARevokedAccess(t *testing.T) {
	t.Parallel()
	cfg, credFile := installedBot(t)
	cred, err := os.ReadFile(credFile)
	require.NoError(t, err)
	r := runWithEngine(t, cfg, func(string) (cli.AccessCheck, error) {
		return cli.AccessCheck{}, &toolresult.ToolError{Code: "UNAVAILABLE", Reason: "ACCESS_REVOKED", Message: "The database access was ended in the BasaltVault account."}
	})
	require.NoError(t, r.err, r.stderr)
	require.Empty(t, r.dialed, "no direct login")
	p := decoded(t, r.res.Code)
	require.Equal(t, setupcode.KindAgent, p.Kind)
	require.True(t, p.HasVerifier(), "a new password, as for a refused login")
	require.NotEmpty(t, r.res.ConnectURL, "the connect link")
	got, err := os.ReadFile(credFile)
	require.NoError(t, err)
	require.Equal(t, string(cred), string(got), "the credential file is unchanged")
	require.FileExists(t, credFile+config.PendingSuffix, "the new password waits in .pending")
}
