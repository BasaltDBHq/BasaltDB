package setup_test

import (
	"crypto/rand"
	"encoding/base64"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant/relaygranttest"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
	"github.com/basaltdbhq/basaltdb/internal/platform/postgres/guard"
	"github.com/basaltdbhq/basaltdb/pkg/setup"
)

// connectOnlyCode is a connect-only code (no target, an engine key, every
// table of schema public) with network set, made with no database.
func connectOnlyCode(t *testing.T, network string) string {
	t.Helper()
	key, _, _ := engineKey(t)
	id, expires, err := setupcode.NewSetupID(time.Now(), rand.Reader)
	require.NoError(t, err)
	verifier, err := setupcode.NewVerifier("not-a-real-password")
	require.NoError(t, err)
	code, err := setupcode.Encode(setupcode.Payload{
		Format: setupcode.Format, SetupID: id, Kind: setupcode.KindInstall, Prefix: "basalt", Engine: key, Network: network,
		Guard: setupcode.Guard{From: 0, To: guard.LatestVersion()}, Build: "1.0.0", ExpiresAt: expires,
		Agent: &setupcode.Agent{
			Name: "bot", AllTables: &setupcode.AllTables{Schemas: []string{"public"}}, Verifier: verifier, StatementTimeoutMs: 30000,
		},
	})
	require.NoError(t, err)
	return code
}

// Describe carries the code's network, so the connect service can tell a
// web-only code from the others.
func TestDescribeCarriesTheNetwork(t *testing.T) {
	t.Parallel()
	desc, err := setup.Describe(request(connectOnlyCode(t, setupcode.NetworkWebOnly)))
	require.NoError(t, err)
	require.Equal(t, setup.NetworkWebOnly, desc.Network)
	require.Equal(t, "WEB_ONLY", setup.NetworkWebOnly)

	desc, err = setup.Describe(request(connectOnlyCode(t, "")))
	require.NoError(t, err)
	require.Empty(t, desc.Network)
}

// EngineID is the contract's engine id of a key: the vectors' engine
// signing key (api/mcp/vault/testdata/engine-id.json).
func TestEngineIDOfTheVectorsKey(t *testing.T) {
	t.Parallel()
	der, err := base64.RawURLEncoding.DecodeString("MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEglfhPHrg8LxuAWlZjdnNSo9CTcShFClz0sAD1eBem80rLis8Tm_wbA0QU_yosHyHSPy47tQX1Pf_1K2TIafeOw")
	require.NoError(t, err)
	require.Equal(t, "R68WFYxAcGgIjMENS5Oqrw", setup.EngineID(der))
}

// The relay hosts are the three compiled in, and a caller's copy cannot
// change the engine's.
func TestRelayHostsAreTheCompiledIn(t *testing.T) {
	t.Parallel()
	hosts := setup.RelayHosts()
	require.Equal(t, []string{"db-relay-us.basaltvault.app", "db-relay-eu.basaltvault.app", "db-relay-sea.basaltvault.app"}, hosts)
	hosts[0] = "relay.attacker.example"
	require.Equal(t, "db-relay-us.basaltvault.app", setup.RelayHosts()[0])
}

// The grant's form constants are the contract's.
func TestRelayGrantForm(t *testing.T) {
	t.Parallel()
	require.Equal(t, "basalt-db-relay-grant.v1+jwt", setup.RelayGrantType)
	require.Equal(t, "ES256", setup.RelayGrantAlgorithm)
	require.Equal(t, "POSTGRES", setup.RelayProtocolPostgres)
	require.Equal(t, 2, setup.RelayMinOpenConnections)
}

// ParseRelayGrant reads every claim of a grant as the engine reads it,
// and refuses what the schema refuses.
func TestParseRelayGrantReadsTheClaims(t *testing.T) {
	t.Parallel()
	_, der, engineID := engineKey(t)
	require.Equal(t, engineID, setup.EngineID(der))
	c := relaygranttest.For(engineID, "db.abcdefghijklmnopqrst.supabase.co", 5432)
	g, err := setup.ParseRelayGrant(relaygranttest.Token(t, c))
	require.NoError(t, err)
	require.Equal(t, setup.RelayGrant{
		RelayHost: c.Aud, EngineID: engineID, GrantID: c.Jti, AccountID: c.AccountID, Agent: c.Agent,
		Protocol: setup.RelayProtocolPostgres, Host: c.Host, Port: c.Port,
		IssuedAt: time.Unix(c.Iat, 0).UTC(), ExpiresAt: time.Unix(c.Exp, 0).UTC(),
		Limits: setup.RelayLimits{OpenConnections: c.Limits.OpenConnections, DailyBytes: c.Limits.DailyBytes},
	}, g)

	for name, edit := range map[string]func(*relaygranttest.Claims){
		"an aud not compiled in":        func(c *relaygranttest.Claims) { c.Aud = "relay.attacker.example" },
		"no agent":                      func(c *relaygranttest.Claims) { c.Agent = "" },
		"no account":                    func(c *relaygranttest.Claims) { c.AccountID = "" },
		"one open connection":           func(c *relaygranttest.Claims) { c.Limits.OpenConnections = 1 },
		"a host not in lowercase":       func(c *relaygranttest.Claims) { c.Host = "DB.example.com" },
		"a protocol the contract lacks": func(c *relaygranttest.Claims) { c.Protocol = "MYSQL" },
	} {
		bad := c
		edit(&bad)
		_, err := setup.ParseRelayGrant(relaygranttest.Token(t, bad))
		require.True(t, setup.RelayGrantInvalid(err), name)
	}
	_, err = setup.ParseRelayGrant("not.a.grant")
	require.True(t, setup.RelayGrantInvalid(err))
	require.False(t, setup.RelayGrantInvalid(nil))
}
