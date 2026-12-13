package app

import (
	"context"
	"encoding/base64"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/channel"
	"github.com/basaltdbhq/basaltdb/internal/core/guardmodel"
	"github.com/basaltdbhq/basaltdb/internal/core/links"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant/relaygranttest"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
	"github.com/basaltdbhq/basaltdb/internal/handoff"
	"github.com/basaltdbhq/basaltdb/internal/handoff/out/connectrpc"
	"github.com/basaltdbhq/basaltdb/internal/handoff/out/handofffiles"
	"github.com/basaltdbhq/basaltdb/internal/testkit/connecttest"
	"github.com/basaltdbhq/basaltdb/pkg/setup"
)

// linkCode is a setup code of the engine with keys: connect-only when
// target is nil, else a code with that target.
func linkCode(t *testing.T, keys *channel.EngineKeys, target *setupcode.Target) (setupcode.Payload, string) {
	t.Helper()
	id, expires, err := setupcode.NewSetupID(time.Now(), nil)
	require.NoError(t, err)
	p := setupcode.Payload{
		Format: setupcode.Format, SetupID: id, Kind: setupcode.KindAgent, Prefix: "basalt", Target: target,
		Guard: setupcode.Guard{From: 1, To: 1}, Build: "0.1.0", ExpiresAt: expires,
		Engine: &setupcode.Engine{PublicKey: base64.RawURLEncoding.EncodeToString(keys.PublicKeySPKI())},
		Agent:  &setupcode.Agent{Name: "bot", StatementTimeoutMs: 30000},
	}
	if target == nil {
		p.Kind = setupcode.KindInstall
		p.Agent.AllTables = &setupcode.AllTables{Schemas: []string{"public"}}
		p.Agent.Verifier = "SCRAM-SHA-256$4096:c2FsdHNhbHRzYWx0c2FsdA==$c3RvcmVkc3RvcmVkc3RvcmVkc3RvcmVkc3RvcmVkc3Q=:c2VydmVyc2VydmVyc2VydmVyc2VydmVyc2VydmVyc2U="
	}
	code, err := setupcode.Encode(p)
	require.NoError(t, err)
	return p, code
}

// linkEngine is an agent-operated engine's link loop over the stand-in
// connect service, on engine.json at path with agent a.
// linkClock is the link loop's clock, which a test moves ahead.
type linkClock struct {
	mu  sync.Mutex
	off time.Duration
}

func (c *linkClock) Now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return time.Now().Add(c.off) }

// advance moves the clock past the wait after a link accepted without a
// grant (5 minutes).
func (c *linkClock) advance() { c.mu.Lock(); defer c.mu.Unlock(); c.off += 6 * time.Minute }

func linkEngine(t *testing.T, keys *channel.EngineKeys, base string, a config.Agent) (*handoff.Linker, handofffiles.EngineLinks, handofffiles.GrantFile, *linkClock) {
	t.Helper()
	return linkEngineHolding(t, keys, base, a, "")
}

// linkEngineHolding is linkEngine with held, a grant the agent holds
// before the loop starts ("" for none).
func linkEngineHolding(t *testing.T, keys *channel.EngineKeys, base string, a config.Agent, held string) (*handoff.Linker, handofffiles.EngineLinks, handofffiles.GrantFile, *linkClock) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "engine.json")
	_, err := config.UpsertAgentVault(path, config.Settings{SocketDir: "/run/basalt", OperatedBy: "AGENT", PagesURL: links.Portal}, a)
	require.NoError(t, err)
	files := handofffiles.EngineLinks{ConfigPath: path}
	grantFile := handofffiles.GrantFile{Dir: t.TempDir(), Agent: a.Name}
	if held != "" {
		require.NoError(t, grantFile.Save(relaygrant.Stored{Token: held, Path: "RELAY"}))
	}
	grants := handoff.NewRelayGrantSet([]string{a.Name}, func(agent string) *handoff.RelayGrants {
		return handoff.NewRelayGrants(handoff.RelayGrantOptions{File: grantFile, EngineID: keys.EngineID(), Agent: agent, Now: time.Now, Log: slog.New(slog.DiscardHandler)})
	})
	client := handoff.NewClient(connectrpc.New(nil, base), keys, time.Now).Paced(handoff.NewSchedule(time.Millisecond, time.Now))
	clk := &linkClock{}
	return handoff.NewLinker(handoff.LinkerOptions{Files: files, Client: client, Grants: grants, Log: slog.New(slog.DiscardHandler), Now: clk.Now}), files, grantFile, clk
}

// storedGrant is the agent's stored grant.
func storedGrant(t *testing.T, f handofffiles.GrantFile) string {
	t.Helper()
	s, err := f.Load()
	require.NoError(t, err)
	require.Empty(t, s.Refused)
	return s.Token
}

func agentLink(t *testing.T, files handofffiles.EngineLinks) *config.Link {
	t.Helper()
	agents, err := files.Agents()
	require.NoError(t, err)
	return agents[0].Link
}

// LinkAccess over the wire: the stand-in checks it as the contract says
// (the hold, its key, the address the person confirmed, the signature over
// the hold's own address), and its refusals reach the engine as the errors
// the link loop acts on.
func TestLinkAccessOverTheConnectProtocol(t *testing.T) {
	t.Parallel()
	keys, err := channel.GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	p, _ := linkCode(t, keys, nil)
	confirmed := setup.Target{Host: "db.example.com", Port: 5432, Database: "app"}
	srv, base := connecttest.Start(t)
	c := handoff.NewClient(connectrpc.New(nil, base), keys, time.Now)
	ctx := context.Background()
	link := func(a setupcode.Address) error {
		_, err := c.Link(ctx, p.SetupID, p.Fingerprint(), a)
		return err
	}

	require.ErrorIs(t, link(setupcode.Address(confirmed)), handoff.ErrNotHeld, "no hold")
	srv.ForgeSetUp(p.SetupID, p.Engine.PublicKey, p.Fingerprint(), confirmed, true)
	other := setupcode.Address(confirmed)
	other.Database = "other"
	require.ErrorIs(t, link(other), handoff.ErrNotHeld, "another database than the hold's")
	require.False(t, srv.Linked(p.SetupID))

	var rl *handoff.RateLimitedError
	srv.RefuseLinks(connecttest.LinkRateLimited)
	require.ErrorAs(t, link(setupcode.Address(confirmed)), &rl)
	srv.RefuseLinks(connecttest.LinkUnavailable)
	require.ErrorIs(t, link(setupcode.Address(confirmed)), handoff.ErrUnavailable)
	srv.RefuseLinks(connecttest.LinkUnimplemented)
	require.ErrorIs(t, link(setupcode.Address(confirmed)), handoff.ErrUnimplemented)
	srv.RefuseLinks("")
	require.False(t, srv.Linked(p.SetupID))

	upper := setupcode.Address(confirmed)
	upper.Host = "DB.Example.COM"
	grant, err := c.Link(ctx, p.SetupID, p.Fingerprint(), upper)
	require.NoError(t, err, "the address is compared and signed in its canonical form")
	require.Empty(t, grant, "no grant while the access is not active")
	require.True(t, srv.Linked(p.SetupID))

	// Once the account service made the access active, the answer carries
	// its grant.
	direct := relaygranttest.Token(t, relaygranttest.Direct(keys.EngineID(), "db.example.com", 5432))
	srv.GrantLinks(direct)
	grant, err = c.Link(ctx, p.SetupID, p.Fingerprint(), setupcode.Address(confirmed))
	require.NoError(t, err)
	require.Equal(t, direct, grant)
}

// A restart between the Yes and the call: the link in engine.json keeps
// the address the person confirmed, and the loop sends that one, never the
// credential file's (which names another database here). Once an answer
// carries the access's grant, the engine keeps it and deletes the link.
func TestLinkAfterARestartSendsTheConfirmedAddress(t *testing.T) {
	t.Parallel()
	keys, err := channel.GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	p, _ := linkCode(t, keys, nil)
	confirmed := setup.Target{Host: "db.example.com", Port: 5432, Database: "app"}
	srv, base := connecttest.Start(t)
	srv.ForgeSetUp(p.SetupID, p.Engine.PublicKey, p.Fingerprint(), confirmed, true)
	a := config.Agent{
		Name: "bot", OSUser: "bot", Store: config.PostgresStore(filepath.Join(t.TempDir(), "bot.url")),
		Link: &config.Link{
			SetupID: p.SetupID, ExpiresAt: p.ExpiresAt, Fingerprint: p.Fingerprint(),
			Address: &config.LinkAddress{Host: confirmed.Host, Port: confirmed.Port, Database: confirmed.Database},
		},
	}
	require.NoError(t, config.WriteFile(a.Store.CredentialFile, []byte("postgres://basalt_agent_bot@elsewhere.example.com:5432/other?sslmode=verify-full\n")))
	l, files, grantFile, clk := linkEngine(t, keys, base, a)
	l.Step(context.Background())
	require.True(t, srv.Linked(p.SetupID))
	require.NotNil(t, agentLink(t, files), "accepted without a grant yet: the engine asks again")
	direct := relaygranttest.Token(t, relaygranttest.Direct(keys.EngineID(), confirmed.Host, confirmed.Port))
	srv.GrantLinks(direct)
	l.Step(context.Background())
	require.NotNil(t, agentLink(t, files), "an accepted link is asked again only after 5 minutes")
	clk.advance()
	l.Step(context.Background())
	require.Nil(t, agentLink(t, files))
	require.Equal(t, direct, storedGrant(t, grantFile))
	calls := srv.LinkCalls()
	l.Step(context.Background())
	require.Equal(t, calls, srv.LinkCalls(), "no call once the link is gone")
}

// A setup with a target: the loop collects its SET_UP hold, which the
// stand-in records as the call that links, until a collect carries the
// access's grant, which the engine keeps. A collect does not link a
// connect-only direct access: only its LinkAccess does.
func TestLinkCollectsATargetSetupOverTheConnectProtocol(t *testing.T) {
	t.Parallel()
	keys, err := channel.GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	target := setupcode.Target{Host: "db.example.com", Port: 5432, Database: "shop"}
	p, code := linkCode(t, keys, &target)
	srv, base := connecttest.Start(t)
	a := config.Agent{
		Name: "bot", OSUser: "bot", Store: config.PostgresStore(filepath.Join(t.TempDir(), "bot.url")),
		Setup: &config.Setup{SetupID: p.SetupID, Kind: guardmodel.SetupAgent, GuardVersion: 1, ExpiresAt: p.ExpiresAt, Code: code, Fingerprint: p.Fingerprint()},
	}
	l, _, grantFile, clk := linkEngine(t, keys, base, a)
	l.Step(context.Background())
	require.False(t, srv.Linked(p.SetupID), "no hold yet")
	srv.ForgeSetUp(p.SetupID, p.Engine.PublicKey, p.Fingerprint(), setup.Target(target), false)
	l.Step(context.Background())
	require.True(t, srv.Linked(p.SetupID))
	require.Empty(t, storedGrant(t, grantFile))
	direct := relaygranttest.Token(t, relaygranttest.Direct(keys.EngineID(), target.Host, target.Port))
	srv.GrantLinks(direct)
	clk.advance()
	l.Step(context.Background())
	require.Equal(t, direct, storedGrant(t, grantFile), "the collect after the link carries the grant")
	srv.GrantLinks("")

	q, _ := linkCode(t, keys, nil)
	srv.ForgeSetUp(q.SetupID, q.Engine.PublicKey, q.Fingerprint(), setup.Target(target), true)
	_, err = handoff.NewClient(connectrpc.New(nil, base), keys, time.Now).Collect(context.Background(), q.SetupID, q.Fingerprint())
	require.NoError(t, err)
	require.False(t, srv.Linked(q.SetupID), "a connect-only direct access's collect links nothing")
}

// A person-operated engine makes no call: it has no link loop, and its
// finisher and the person's Yes keep no link. Neither does an engine run
// as root on a computer that is not a recognized bot computer, or one whose
// key is refused.
func TestOnlyAnAgentOperatedEngineLinks(t *testing.T) {
	t.Parallel()
	keys, err := channel.GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	log := slog.New(slog.DiscardHandler)
	agentOperated := config.Config{OperatedBy: "AGENT"}
	require.NotNil(t, newLinker(agentEnv{cfg: agentOperated, keys: keys}, log))
	require.Nil(t, newLinker(agentEnv{cfg: config.Config{OperatedBy: "PERSON"}, keys: keys}, log))
	require.Nil(t, newLinker(agentEnv{cfg: agentOperated, keys: keys, asRoot: true}, log))
	require.Nil(t, newLinker(agentEnv{cfg: agentOperated}, log))

	files, err := agentFilesFor(agentEnv{cfg: config.Config{OperatedBy: "PERSON"}, keys: keys}, config.Agent{Name: "bot"})
	require.NoError(t, err)
	pf, ok := files.(handofffiles.PathFiles)
	require.True(t, ok)
	require.Nil(t, pf.Link, "a person-operated engine's finisher keeps no link")
}

// A relay access's database set up again with a target code: BasaltVault
// ends the relay access once the new one is active. The new access's link,
// accepted without a grant the engine takes, forgets the relay grant (so its REVOKED stops
// nothing), and the new access's direct grant, when it comes, is kept.
func TestANewAccessLinkReplacesTheRelayGrant(t *testing.T) {
	t.Parallel()
	keys, err := channel.GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	target := setupcode.Target{Host: "db.example.com", Port: 5432, Database: "shop"}
	p, code := linkCode(t, keys, &target)
	srv, base := connecttest.Start(t)
	a := config.Agent{
		Name: "bot", OSUser: "bot", Store: config.PostgresStore(filepath.Join(t.TempDir(), "bot.url")),
		Setup: &config.Setup{SetupID: p.SetupID, Kind: guardmodel.SetupAgent, GuardVersion: 1, ExpiresAt: p.ExpiresAt, Code: code, Fingerprint: p.Fingerprint()},
	}
	relay := relaygranttest.Token(t, relaygranttest.For(keys.EngineID(), target.Host, target.Port))
	l, _, grantFile, clk := linkEngineHolding(t, keys, base, a, relay)
	l.Step(context.Background())
	require.Equal(t, relay, storedGrant(t, grantFile), "no hold yet: the relay grant stays")
	// The answer's grant is one the engine refuses (another engine's).
	srv.GrantLinks(relaygranttest.Token(t, relaygranttest.Direct("AnotherEngineAAAAAAAAA", target.Host, target.Port)))
	srv.ForgeSetUp(p.SetupID, p.Engine.PublicKey, p.Fingerprint(), setup.Target(target), false)
	l.Step(context.Background())
	require.True(t, srv.Linked(p.SetupID))
	require.Empty(t, storedGrant(t, grantFile), "the new access is linked: the old access's relay grant is forgotten")
	stored, err := grantFile.Load()
	require.NoError(t, err)
	require.NotNil(t, stored.Unlinked)

	direct := relaygranttest.Direct(keys.EngineID(), target.Host, target.Port)
	direct.AccessID = "acc1AAAAAAAAAAAAAAAAAA"
	token := relaygranttest.Token(t, direct)
	srv.GrantLinks(token)
	clk.advance()
	l.Step(context.Background())
	require.Equal(t, token, storedGrant(t, grantFile), "the new access's direct grant is kept")
}
