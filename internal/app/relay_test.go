package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/channel"
	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant/relaygranttest"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
	"github.com/basaltdbhq/basaltdb/internal/handoff"
	"github.com/basaltdbhq/basaltdb/internal/handoff/out/handofffiles"
	"github.com/basaltdbhq/basaltdb/internal/platform/postgres/pgdial"
)

// Each agent's connections use only its own grant. Two agents on the same
// database host and port (two roles on one Supabase project): the one with
// no grant goes direct and never presents the other's grant or counts
// against its connections, and dropping one agent's grant leaves the
// other's.
func TestAgentRelayUsesOnlyTheAgentsOwnGrant(t *testing.T) {
	t.Parallel()
	keys, err := channel.GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	dir := t.TempDir()
	env := agentEnv{keys: keys, cfg: config.Config{}}
	env.grants = handoff.NewRelayGrantSet([]string{"bot", "other_bot"}, func(agent string) *handoff.RelayGrants {
		return handoff.NewRelayGrants(handoff.RelayGrantOptions{
			File: handofffiles.GrantFile{Dir: dir, Agent: agent}, EngineID: keys.EngineID(), Agent: agent, Now: time.Now, Log: slog.New(slog.DiscardHandler),
		})
	})
	addr := setupcode.Address{Host: relayCaseHost, Port: relayCasePort}
	ctx := context.Background()
	require.Nil(t, env.agentRelay("bot")(ctx), "no grant: direct")

	first := relaygranttest.Token(t, relaygranttest.For(keys.EngineID(), relayCaseHost, relayCasePort))
	require.NoError(t, env.grants.Agent("bot").Adopt(first, addr))
	r := env.agentRelay("bot")(ctx)
	require.NotNil(t, r)
	require.Equal(t, first, r.Token)
	require.NotNil(t, r.Observe)
	require.Nil(t, env.agentRelay("other_bot")(ctx), "the other agent on the same host and port goes direct")

	// A grant for the first agent is not adopted for the other.
	require.ErrorIs(t, env.grants.Agent("other_bot").Adopt(first, addr), handoff.ErrGrantNotOurs)
	c := relaygranttest.For(keys.EngineID(), relayCaseHost, relayCasePort)
	c.Agent = "other_bot"
	second := relaygranttest.Token(t, c)
	require.NoError(t, env.grants.Agent("other_bot").Adopt(second, addr))
	require.Equal(t, second, env.agentRelay("other_bot")(ctx).Token)
	require.NoError(t, env.grants.Agent("other_bot").DropFor(addr))
	require.Nil(t, env.agentRelay("other_bot")(ctx), "its grant dropped: direct, not the first agent's")
	require.Equal(t, first, env.agentRelay("bot")(ctx).Token, "the first agent keeps its own")

	// A dial of one agent is seen in its own status only.
	env.agentRelay("bot")(ctx).Observe(&pgdial.RelayClosedError{Code: 4103})
	require.Equal(t, handoff.RelayUnreachable, env.grants.Agent("bot").For(relayCaseHost, relayCasePort).Status().State)
	require.Nil(t, env.grants.Agent("other_bot").For(relayCaseHost, relayCasePort).Status())

	require.Nil(t, env.agentRelay("missing"), "an agent the set does not hold: direct")
	require.Nil(t, agentEnv{}.agentRelay("bot"), "no grants: direct")
}

// renewerFunc is a GrantRenewer.
type renewerFunc func(ctx context.Context, token string) (string, error)

func (f renewerFunc) Renew(ctx context.Context, token string) (string, error) { return f(ctx, token) }

// Every relay the engine makes for an agent, the pool's, the single
// connections' and the reach probe's, presents the grant the agent holds
// when it dials, so after a renewal none presents the one it replaced. The
// expiry that goes with it (what the pool retires by) is the renewed
// grant's too.
func TestAgentRelayPresentsTheRenewedGrantAfterARenewal(t *testing.T) {
	t.Parallel()
	keys, err := channel.GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	now := time.Now().Truncate(time.Second)
	old := relaygranttest.For(keys.EngineID(), relayCaseHost, relayCasePort)
	old.Iat, old.Exp = now.Add(-6*time.Minute).Unix(), now.Add(4*time.Minute).Unix()
	oldToken := relaygranttest.Token(t, old)
	fresh := relaygranttest.For(keys.EngineID(), relayCaseHost, relayCasePort)
	fresh.Iat, fresh.Exp = now.Unix(), now.Add(10*time.Minute).Unix()
	freshToken := relaygranttest.Token(t, fresh)
	renewals := 0
	renewer := renewerFunc(func(_ context.Context, token string) (string, error) {
		require.Equal(t, oldToken, token)
		renewals++
		return freshToken, nil
	})
	dir := t.TempDir()
	require.NoError(t, handofffiles.GrantFile{Dir: dir, Agent: "bot"}.Save(relaygrant.Stored{Token: oldToken}))
	env := agentEnv{keys: keys, cfg: config.Config{}}
	env.grants = handoff.NewRelayGrantSet([]string{"bot"}, func(agent string) *handoff.RelayGrants {
		return handoff.NewRelayGrants(handoff.RelayGrantOptions{
			File: handofffiles.GrantFile{Dir: dir, Agent: agent}, Renewer: renewer, EngineID: keys.EngineID(), Agent: agent,
			Now: time.Now, Log: slog.New(slog.DiscardHandler), Jitter: func() float64 { return 0 },
		})
	})
	pool := env.agentRelay("bot") // made once, as the pool and the singles hold it

	r := pool(context.Background())
	require.NotNil(t, r)
	require.Equal(t, freshToken, r.Token, "past half its life: renewed before the dial")
	require.Equal(t, 1, renewals)
	require.True(t, r.Expires.After(now.Add(9*time.Minute)), "the renewed grant's expiry, not the first one's")

	for name, relay := range map[string]pgdial.RelaySource{
		"pool":         env.agentRelay("bot"),
		"single":       env.agentRelay("bot"),
		"the held one": pool,
	} {
		got := relay(context.Background())
		require.NotNil(t, got, name)
		require.Equal(t, freshToken, got.Token, name)
	}
	require.NotNil(t, env.relayReach("bot"), "the reach probe asks the same source per call")
	require.Equal(t, 1, renewals, "one renewal for all of them")
}

// A reload builds the grants again from engine.json as it is then, so an
// agent added since the start (a new connect-only agent) has its own.
func TestOpenRelayGrantsCoversEveryAgent(t *testing.T) {
	t.Parallel()
	keys, err := channel.GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	log := slog.New(slog.DiscardHandler)
	set := openRelayGrants(config.Config{OperatedBy: "AGENT", Agents: []config.Agent{{Name: "bot"}}}, t.TempDir(), keys, false, nil, nil, false, log)
	require.NotNil(t, set.Agent("bot"))
	require.Nil(t, set.Agent("new_bot"))
	set = openRelayGrants(config.Config{OperatedBy: "AGENT", Agents: []config.Agent{{Name: "bot"}, {Name: "new_bot"}}}, t.TempDir(), keys, false, nil, nil, false, log)
	require.NotNil(t, set.Agent("new_bot"))
	require.Nil(t, openRelayGrants(config.Config{OperatedBy: "AGENT", Agents: []config.Agent{{Name: "bot"}}}, t.TempDir(), nil, false, nil, nil, false, log), "no key: no relay")
	require.Nil(t, openRelayGrants(config.Config{OperatedBy: "AGENT", Agents: []config.Agent{{Name: "bot"}}}, t.TempDir(), keys, true, nil, nil, false, log), "as root: no relay")
}

// A person-operated engine never collects, renews or keeps a grant, and
// never reads a grant file it finds in its state directory: a grant whose
// access ended there stops nothing, and nothing asks the connect service.
func TestAPersonOperatedEngineNeverReadsAGrant(t *testing.T) {
	t.Parallel()
	keys, err := channel.GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	dir := t.TempDir()
	c := relaygranttest.Direct(keys.EngineID(), relayCaseHost, relayCasePort)
	require.NoError(t, handofffiles.GrantFile{Dir: dir, Agent: "bot"}.Save(relaygrant.Stored{Token: relaygranttest.Token(t, c), Refused: handoff.RefusedRevoked}))
	renewer := renewerFunc(func(context.Context, string) (string, error) {
		t.Error("a person-operated engine never renews")
		return "", handoff.ErrGrantRevoked
	})
	for _, operatedBy := range []string{"PERSON", ""} {
		cfg := config.Config{OperatedBy: operatedBy, Agents: []config.Agent{{Name: "bot"}}}
		set := openRelayGrants(cfg, dir, keys, false, renewer, nil, false, slog.New(slog.DiscardHandler))
		require.Nil(t, set, "no grants on a person-operated engine")
		env := agentEnv{keys: keys, cfg: cfg, grants: set}
		require.Nil(t, env.agentRelay("bot"), "every connection is direct and nothing stops it")
		require.Nil(t, newLinker(env, slog.New(slog.DiscardHandler)))
	}
	set := openRelayGrants(config.Config{OperatedBy: "AGENT", Agents: []config.Agent{{Name: "bot"}}}, dir, keys, false, nil, nil, false, slog.New(slog.DiscardHandler))
	require.Error(t, set.Agent("bot").Stopped(), "the same file stops an agent-operated engine's agent")
}

func TestRelayOutcome(t *testing.T) {
	t.Parallel()
	require.Equal(t, handoff.RelayOutcome{Connected: true}, relayOutcome(nil))
	require.Equal(t, handoff.RelayOutcome{Close: "BYTE_LIMIT"}, relayOutcome(fmt.Errorf("dial: %w", &pgdial.RelayClosedError{Code: 4103})))
	require.Equal(t, handoff.RelayOutcome{}, relayOutcome(errors.New("the database relay does not answer")))
}

// A relay probe's errors reach the handoff as it reads them: the address
// with a close that could not reach the database, a host the relay path
// does not carry as a refused address, and anything else as it is.
func TestRelayProbeError(t *testing.T) {
	t.Parallel()
	require.Equal(t, handoff.RelayOutcome{Close: "DATABASE_UNREACHABLE", Address: "203.0.113.7:5432", Reach: "NO_ROUTE"},
		relayOutcome(&pgdial.RelayClosedError{Code: 4105, Reason: "DATABASE_UNREACHABLE 203.0.113.7:5432"}))
	require.NoError(t, relayProbeError(nil))
	var rd *handoff.RelayDatabaseError
	require.ErrorAs(t, relayProbeError(fmt.Errorf("tls: %w", &pgdial.RelayClosedError{Code: 4105, Reason: "DATABASE_UNREACHABLE 203.0.113.7:5432"})), &rd)
	require.Equal(t, "203.0.113.7:5432", rd.Address)
	r, ok := handoff.ReachOf(relayProbeError(&pgdial.RelayClosedError{Code: 4107, Reason: "ADDRESS_REFUSED"}))
	require.True(t, ok)
	require.Equal(t, handoff.ReasonAddressRefused, r.Reason)
	require.Equal(t, handoff.RelayOutcome{Close: "ADDRESS_REFUSED", Reach: "ADDRESS_REFUSED"}, relayOutcome(&pgdial.RelayClosedError{Code: 4107}))
	for _, err := range []error{pgdial.ErrRelayHost, pgdial.ErrRelayNotVerifyFull, pgdial.ErrRelayGrantProtocol, &pgdial.RelayClosedError{Code: 4107}} {
		require.ErrorIs(t, relayProbeError(err), setupcode.ErrAddressInvalid, err.Error())
	}
	other := &pgdial.RelayClosedError{Code: 4106}
	require.Same(t, error(other), relayProbeError(other))
}

// A renewal the connect service refuses is final for that agent: the next
// connections fail locally with the refusal's problem and no dial reaches
// the relay, and status keeps the problem.
func TestAgentRelayStopsDialingOnceRenewalIsRefused(t *testing.T) {
	t.Parallel()
	keys, err := channel.GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	var dials atomic.Int32
	fakeRelay := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { dials.Add(1) }))
	t.Cleanup(fakeRelay.Close)

	now := time.Now().Truncate(time.Second)
	c := relaygranttest.For(keys.EngineID(), relayCaseHost, relayCasePort)
	c.Iat, c.Exp = now.Add(-6*time.Minute).Unix(), now.Add(-time.Minute).Unix() // expired
	dir := t.TempDir()
	require.NoError(t, handofffiles.GrantFile{Dir: dir, Agent: "bot"}.Save(relaygrant.Stored{Token: relaygranttest.Token(t, c)}))
	renewer := renewerFunc(func(context.Context, string) (string, error) { return "", handoff.ErrGrantRevoked })
	env := agentEnv{keys: keys, cfg: config.Config{RelayURL: "ws" + strings.TrimPrefix(fakeRelay.URL, "http")}}
	env.grants = handoff.NewRelayGrantSet([]string{"bot"}, func(agent string) *handoff.RelayGrants {
		return handoff.NewRelayGrants(handoff.RelayGrantOptions{
			File: handofffiles.GrantFile{Dir: dir, Agent: agent}, Renewer: renewer, EngineID: keys.EngineID(), Agent: agent,
			Now: time.Now, Log: slog.New(slog.DiscardHandler), Jitter: func() float64 { return 0 },
		})
	})
	relay := env.agentRelay("bot")

	for range 3 {
		_, err = pgdial.RelayHandshake(context.Background(), relay, relayCaseHost, relayCasePort)
		require.ErrorIs(t, err, handoff.ErrGrantRevoked)
		// The access ended: a tool answers UNAVAILABLE reason
		// ACCESS_REVOKED, never retried, on the relay path too.
		var te *toolresult.ToolError
		require.ErrorAs(t, err, &te)
		require.Equal(t, guidance.ReasonAccessRevoked, te.Reason)
	}
	require.Zero(t, dials.Load(), "no dial reaches the relay")

	status := env.grants.Agent("bot").For(relayCaseHost, relayCasePort)
	require.Equal(t, handoff.RelayUnreachable, status.Status().State)
	var ps guidance.Problems
	require.True(t, status.AddProblem(&ps))
}

// A direct agent whose access ended: its connections fail before they dial,
// with UNAVAILABLE reason ACCESS_REVOKED, whatever relay the engine is set
// up with; the finisher's setup login still reaches the database.
func TestADirectAgentWhoseAccessEndedNeverDials(t *testing.T) {
	t.Parallel()
	keys, err := channel.GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	var dials atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			_ = conn.Close()
		}
	}()
	addr, ok := ln.Addr().(*net.TCPAddr)
	require.True(t, ok)

	dir := t.TempDir()
	c := relaygranttest.Direct(keys.EngineID(), "127.0.0.1", addr.Port)
	require.NoError(t, handofffiles.GrantFile{Dir: dir, Agent: "bot"}.Save(relaygrant.Stored{Token: relaygranttest.Token(t, c), Refused: handoff.RefusedRevoked}))
	cfg := config.Config{OperatedBy: "AGENT", Agents: []config.Agent{{Name: "bot"}}}
	env := agentEnv{keys: keys, cfg: cfg, grants: openRelayGrants(cfg, dir, keys, false, nil, nil, false, slog.New(slog.DiscardHandler))}
	dsn := fmt.Sprintf("host=127.0.0.1 port=%d user=bot password=stand-in dbname=app sslmode=disable connect_timeout=2", addr.Port)

	_, err = pgdial.ConnectEngine(context.Background(), dsn, env.agentRelay("bot"))
	var te *toolresult.ToolError
	require.ErrorAs(t, err, &te)
	require.Equal(t, guidance.ReasonAccessRevoked, te.Reason)
	require.Zero(t, dials.Load(), "no login reaches the database")

	_, err = pgdial.ConnectEngine(context.Background(), dsn, env.exemptLoginRelay("bot"))
	require.Error(t, err, "the stand-in closes every connection")
	require.False(t, errors.As(err, &te), "the setup login is not stopped")
	require.Positive(t, dials.Load(), "the setup login reaches the database")
}

// A relay access whose network is no longer web-only connects directly:
// its grant never reaches a relay, and once its access ended its
// connections fail before they dial, while the exempt logins still connect.
func TestARelayAccessOnTheDirectPathDialsDirectly(t *testing.T) {
	t.Parallel()
	keys, err := channel.GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	var relayDials atomic.Int32
	fakeRelay := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { relayDials.Add(1) }))
	t.Cleanup(fakeRelay.Close)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	var dials atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			dials.Add(1)
			_ = conn.Close()
		}
	}()
	addr, ok := ln.Addr().(*net.TCPAddr)
	require.True(t, ok)

	dir := t.TempDir()
	now := time.Now().Truncate(time.Second)
	c := relaygranttest.For(keys.EngineID(), "127.0.0.1", addr.Port)
	c.Iat, c.Exp = now.Add(-time.Minute).Unix(), now.Add(9*time.Minute).Unix()
	file := handofffiles.GrantFile{Dir: dir, Agent: "bot"}
	require.NoError(t, file.Save(relaygrant.Stored{Token: relaygranttest.Token(t, c)}))
	cfg := config.Config{OperatedBy: "AGENT", RelayURL: "ws" + strings.TrimPrefix(fakeRelay.URL, "http"), Agents: []config.Agent{{Name: "bot"}}}
	notWebOnly := func(context.Context, string) (bool, bool) { return false, true }
	env := agentEnv{keys: keys, cfg: cfg, grants: openRelayGrants(cfg, dir, keys, false, nil, notWebOnly, false, slog.New(slog.DiscardHandler))}
	dsn := fmt.Sprintf("host=127.0.0.1 port=%d user=bot password=stand-in dbname=app sslmode=disable connect_timeout=2", addr.Port)
	// The renewal loop decides the path; a dial only reads it.
	done := env.grants.Agent("bot").StartPathCheck(context.Background())
	require.NotNil(t, done)
	<-done

	_, err = pgdial.ConnectEngine(context.Background(), dsn, env.agentRelay("bot"))
	require.Error(t, err, "the stand-in closes every connection")
	require.Positive(t, dials.Load(), "the connection is direct")
	require.Zero(t, relayDials.Load(), "the grant never reaches the relay")

	// A restart reads the path from the grant file, with no check.
	require.NoError(t, file.Save(relaygrant.Stored{Token: relaygranttest.Token(t, c), Refused: handoff.RefusedRevoked, Path: handoff.PathDirect}))
	env.grants = openRelayGrants(cfg, dir, keys, false, nil, nil, false, slog.New(slog.DiscardHandler))
	before := dials.Load()
	_, err = pgdial.ConnectEngine(context.Background(), dsn, env.agentRelay("bot"))
	var te *toolresult.ToolError
	require.ErrorAs(t, err, &te)
	require.Equal(t, guidance.ReasonAccessRevoked, te.Reason)
	require.Equal(t, before, dials.Load(), "no login reaches the database")
	_, err = pgdial.ConnectEngine(context.Background(), dsn, env.exemptLoginRelay("bot"))
	require.False(t, errors.As(err, &te), "an exempt login is not stopped")
	require.Greater(t, dials.Load(), before)
	require.Zero(t, relayDials.Load())
}
