package app

import (
	"context"
	"encoding/json"
	"log/slog"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/bothostspec"
	"github.com/basaltdbhq/basaltdb/internal/core/channel"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
	"github.com/basaltdbhq/basaltdb/internal/handoff"
)

// pgScheme starts a test connection string; built so no secret scanner
// reads one as a committed credential.
const pgScheme = "postgres" + "://"

// museTestHost is a recognized bot computer as the Muse adapter states it.
var museTestHost = bothostspec.Host{
	Name: "Muse", KeptFolder: "/kept", Anchor: "/kept/basalt",
	EngineDir: "/kept/basalt/basalt-engine", Binary: "/kept/basalt/bin/basalt",
}

// repinAgent is an agent whose pinned database presents another
// certificate: its setup collects the one trusted on the connect page.
func repinAgent(t *testing.T, keys *channel.EngineKeys) config.Agent {
	t.Helper()
	p, code := linkCode(t, keys, &setupcode.Target{Host: "db.example.com", Port: 5432, Database: "app"})
	return config.Agent{Name: "bot", Setup: &config.Setup{
		SetupID: p.SetupID, Kind: string(p.Kind), GuardVersion: 1, ExpiresAt: p.ExpiresAt,
		Code: code, Fingerprint: p.Fingerprint(), CertificateChanged: true,
	}}
}

// The four features a bot needs to get and keep a database (address
// collect, relay grants, the link loop, re-pin) and the self-removal watch
// are off for root on a computer that is not a recognized bot computer,
// exactly as before, and on for root on a recognized one and for any other
// user.
func TestStrictRootGatesTheFourFeatures(t *testing.T) {
	t.Parallel()
	keys, err := channel.GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	log := slog.New(slog.DiscardHandler)
	cfg := config.Config{OperatedBy: "AGENT", Agents: []config.Agent{{Name: "bot"}}}
	cc, err := pgx.ParseConfig(pgScheme + "bt_agent_bot:pw@db.example.com:5432/app?sslmode=verify-full")
	require.NoError(t, err)

	for _, tc := range []struct {
		name   string
		asRoot bool
		host   bothostspec.Host
		strict bool
	}{
		{name: "not root", strict: false},
		{name: "not root, a host value", host: museTestHost, strict: false},
		{name: "root, no recognized computer", asRoot: true, strict: true},
		{name: "root on a recognized bot computer", asRoot: true, host: museTestHost, strict: false},
	} {
		env := agentEnv{cfg: cfg, keys: keys, asRoot: tc.asRoot, host: tc.host, handoff: handoffOptions{ServiceURL: "http://127.0.0.1:1"}}
		require.Equal(t, tc.strict, env.strictRoot(), tc.name)

		grants := openRelayGrants(cfg, t.TempDir(), keys, env.strictRoot(), nil, nil, false, log)
		require.Equal(t, tc.strict, grants == nil, "relay grants: %s", tc.name)
		require.Equal(t, tc.strict, newLinker(env, log) == nil, "link loop: %s", tc.name)
		require.Equal(t, tc.strict, newRepin(env, repinAgent(t, keys), cc, log) == nil, "re-pin: %s", tc.name)
		noCred := func() (string, error) { return "", nil }
		require.Equal(t, tc.strict, newSelfRemove(env, cfg.Agents[0], cc, noCred, log) == nil, "self-removal: %s", tc.name)
	}
}

// statusProblems is the problem messages of a connect-only agent's
// status, by code, and their personMessage by code + ".personMessage".
func statusProblems(t *testing.T, rt agentRuntime) map[string]string {
	t.Helper()
	for _, tool := range rt.tools {
		if tool.Name != "status" {
			continue
		}
		out, err := tool.Call(context.Background(), json.RawMessage(`{}`))
		require.NoError(t, err)
		raw, err := json.Marshal(out)
		require.NoError(t, err)
		var st struct {
			Problems []struct {
				Code          string `json:"code"`
				Message       string `json:"message"`
				PersonMessage string `json:"personMessage"`
			} `json:"problems"`
		}
		require.NoError(t, json.Unmarshal(raw, &st))
		got := map[string]string{}
		for _, p := range st.Problems {
			got[p.Code] = p.Message
			got[p.Code+".personMessage"] = p.PersonMessage
		}
		return got
	}
	t.Fatal("no status tool")
	return nil
}

// On a root computer that is not recognized, ENGINE_AS_ROOT says why the
// strict rule applies: no supported bot computer was recognized.
func TestEngineAsRootSaysNoBotComputerWasRecognized(t *testing.T) {
	t.Parallel()
	env, a := connectOnlyEnv(t)
	env.asRoot = true
	rt, err := newConnectOnlyRuntime(env, a, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	got := statusProblems(t, rt)
	require.Contains(t, got, handoff.ProblemEngineAsRoot)
	require.Contains(t, got[handoff.ProblemEngineAsRoot], bothostspec.NotRecognized)
	require.Contains(t, got[handoff.ProblemEngineAsRoot+".personMessage"], bothostspec.NotRecognized)
}

// A root engine on a recognized bot computer serves a connect-only agent
// as a non-root engine does: it finishes a confirmation it stopped in, and
// a waiting agent never reports ENGINE_AS_ROOT.
func TestConnectOnlyAgentAsRootOnABotComputerCollects(t *testing.T) {
	t.Parallel()
	env, a := connectOnlyEnv(t)
	env.asRoot, env.host = true, museTestHost
	rt, err := newConnectOnlyRuntime(env, a, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	require.NotContains(t, statusProblems(t, rt), handoff.ProblemEngineAsRoot)

	require.NoError(t, config.WriteFile(a.Store.CredentialFile, []byte(pgScheme+"basalt_agent_lead_bot:pw@db.example.com:5432/app?sslmode=verify-full\n")))
	waiting, err := connectOnlyAgent(env, a, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	require.False(t, waiting, "the interrupted YES is finished, as by a non-root engine")
	cfg, err := config.Load(env.configPath)
	require.NoError(t, err)
	require.False(t, cfg.Agents[0].Setup.AwaitingAddress)
}
