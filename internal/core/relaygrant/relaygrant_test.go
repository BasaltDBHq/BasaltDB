package relaygrant_test

import (
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/controlplane"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant/relaygranttest"
)

const (
	engineID = "AAAAAAAAAAAAAAAAAAAAAA"
	host     = "db.abcdefghijklmnopqrst.supabase.co"
)

func TestParseReadsTheContractsClaims(t *testing.T) {
	t.Parallel()
	c := relaygranttest.For(engineID, host, 5432)
	g, err := relaygrant.Parse(relaygranttest.Token(t, c))
	require.NoError(t, err)
	require.Equal(t, "db-relay-us.basaltvault.app", g.RelayHost)
	require.Equal(t, engineID, g.EngineID)
	require.Equal(t, c.Jti, g.GrantID)
	require.Equal(t, relaygranttest.AccessID, g.AccessID)
	require.Equal(t, relaygrant.ProtocolPostgres, g.Protocol)
	require.Equal(t, host, g.Host)
	require.Equal(t, 5432, g.Port)
	require.Equal(t, 3, g.Limits.OpenConnections)
	require.Equal(t, time.Unix(c.Exp, 0).UTC(), g.ExpiresAt)
	require.Equal(t, time.Unix(c.Iat, 0).UTC(), g.IssuedAt)
}

// The header's kid names the connect service's signing key for the relay;
// the engine checks typ and alg only and reads past kid.
func TestParseReadsPastTheKeyID(t *testing.T) {
	t.Parallel()
	c := relaygranttest.For(engineID, host, 5432)
	for _, kid := range []string{"connect-prod-2026-12", "another-key"} {
		token := relaygranttest.Signed(t, map[string]any{"typ": relaygrant.TokenType, "kid": kid}, relaygranttest.Map(t, c))
		g, err := relaygrant.Parse(token)
		require.NoError(t, err, kid)
		require.Equal(t, relaygranttest.AccessID, g.AccessID)
	}
}

// The core reads any TCP port: which ports a protocol may use is the
// relay's and the store adapter's rule, not the grant parser's.
func TestParseTakesAnyTCPPort(t *testing.T) {
	t.Parallel()
	for _, port := range []int{1, 5433, 65535} {
		g, err := relaygrant.Parse(relaygranttest.Token(t, relaygranttest.For(engineID, host, port)))
		require.NoError(t, err, port)
		require.Equal(t, port, g.Port)
	}
}

func TestParseRefusesWhatTheSchemaRefuses(t *testing.T) {
	t.Parallel()
	edit := func(f func(*relaygranttest.Claims)) relaygranttest.Claims {
		c := relaygranttest.For(engineID, host, 5432)
		f(&c)
		return c
	}
	cases := map[string]relaygranttest.Claims{
		"an audience not compiled in": edit(func(c *relaygranttest.Claims) { c.Aud = "relay.attacker.example" }),
		"a look-alike audience":       edit(func(c *relaygranttest.Claims) { c.Aud = "db-relay-us.basaltvault.app.evil" }),
		"a short engine id":           edit(func(c *relaygranttest.Claims) { c.Sub = "abc" }),
		"another protocol":            edit(func(c *relaygranttest.Claims) { c.Protocol = "MYSQL" }),
		"a lowercase protocol":        edit(func(c *relaygranttest.Claims) { c.Protocol = "postgres" }),
		"an uppercase host":           edit(func(c *relaygranttest.Claims) { c.Host = strings.ToUpper(host) }),
		"no host":                     edit(func(c *relaygranttest.Claims) { c.Host = "" }),
		"port 0":                      edit(func(c *relaygranttest.Claims) { c.Port = 0 }),
		"port 65536":                  edit(func(c *relaygranttest.Claims) { c.Port = 65536 }),
		"no agent":                    edit(func(c *relaygranttest.Claims) { c.Agent = "" }),
		"an agent that is not a name": edit(func(c *relaygranttest.Claims) { c.Agent = "Bad Agent" }),
		"no account":                  edit(func(c *relaygranttest.Claims) { c.AccountID = "" }),
		"an email account":            edit(func(c *relaygranttest.Claims) { c.AccountID = "a@b.example" }),
		"a bad jti":                   edit(func(c *relaygranttest.Claims) { c.Jti = "not-a-uuid" }),
		"no access id":                edit(func(c *relaygranttest.Claims) { c.AccessID = "" }),
		"a short access id":           edit(func(c *relaygranttest.Claims) { c.AccessID = "acc0AAAAAAAAAAAAAAAAA" }),
		"a long access id":            edit(func(c *relaygranttest.Claims) { c.AccessID = "acc0AAAAAAAAAAAAAAAAAAA" }),
		"an access id with a dot":     edit(func(c *relaygranttest.Claims) { c.AccessID = "acc0AAAAAAAAAAAAAAAAA." }),
		"no connections":              edit(func(c *relaygranttest.Claims) { c.Limits.OpenConnections = 0 }),
		"one connection":              edit(func(c *relaygranttest.Claims) { c.Limits.OpenConnections = 1 }),
	}
	for name, c := range cases {
		_, err := relaygrant.Parse(relaygranttest.Token(t, c))
		require.ErrorIs(t, err, relaygrant.ErrInvalid, name)
	}

	typ := map[string]any{"typ": relaygrant.TokenType}
	claims := func(f func(jwt.MapClaims)) jwt.MapClaims {
		m := relaygranttest.Map(t, relaygranttest.For(engineID, host, 5432))
		f(m)
		return m
	}
	for name, token := range map[string]string{
		"an unknown claim":   relaygranttest.Signed(t, typ, claims(func(m jwt.MapClaims) { m["sslmode"] = "disable" })),
		"an old format":      relaygranttest.Signed(t, typ, claims(func(m jwt.MapClaims) { m["format"] = 1 })),
		"no limits":          relaygranttest.Signed(t, typ, claims(func(m jwt.MapClaims) { delete(m, "limits") })),
		"no accessId":        relaygranttest.Signed(t, typ, claims(func(m jwt.MapClaims) { delete(m, "accessId") })),
		"a numeric accessId": relaygranttest.Signed(t, typ, claims(func(m jwt.MapClaims) { m["accessId"] = 7 })),
		"no exp":             relaygranttest.Signed(t, typ, claims(func(m jwt.MapClaims) { delete(m, "exp") })),
		"no iat":             relaygranttest.Signed(t, typ, claims(func(m jwt.MapClaims) { delete(m, "iat") })),
		"an aud array":       relaygranttest.Signed(t, typ, claims(func(m jwt.MapClaims) { m["aud"] = []string{controlplane.RelayHosts()[0]} })),
		"a fractional exp":   relaygranttest.Signed(t, typ, claims(func(m jwt.MapClaims) { m["exp"] = 1.5 })),
		"no typ":             relaygranttest.Signed(t, nil, claims(func(jwt.MapClaims) {})),
		"another typ":        relaygranttest.Signed(t, map[string]any{"typ": "JWT"}, claims(func(jwt.MapClaims) {})),
		"an older typ":       relaygranttest.Signed(t, map[string]any{"typ": "basalt-db-relay-grant.v0+jwt"}, claims(func(jwt.MapClaims) {})),
		"alg none":           relaygranttest.Signed(t, map[string]any{"typ": relaygrant.TokenType, "alg": "none"}, claims(func(jwt.MapClaims) {})),
		"alg HS256":          relaygranttest.Signed(t, map[string]any{"typ": relaygrant.TokenType, "alg": "HS256"}, claims(func(jwt.MapClaims) {})),
		"alg ES384":          relaygranttest.Signed(t, map[string]any{"typ": relaygrant.TokenType, "alg": "ES384"}, claims(func(jwt.MapClaims) {})),
		"the old prefix":     "basalt-db-relay-grant.1." + relaygranttest.Token(t, relaygranttest.For(engineID, host, 5432)),
		"two segments":       strings.Join(strings.Split(relaygranttest.Token(t, relaygranttest.For(engineID, host, 5432)), ".")[:2], "."),
		"a short signature":  shortSig(t),
		"":                   "",
	} {
		_, err := relaygrant.Parse(token)
		require.ErrorIs(t, err, relaygrant.ErrInvalid, name)
	}
}

func shortSig(t *testing.T) string {
	t.Helper()
	parts := strings.Split(relaygranttest.Token(t, relaygranttest.For(engineID, host, 5432)), ".")
	parts[2] = base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	return strings.Join(parts, ".")
}

// A grant whose aud is the connect service's own audience is a direct
// access's grant: it names no relay, so the engine dials nothing with it.
func TestParseReadsADirectGrant(t *testing.T) {
	t.Parallel()
	g, err := relaygrant.Parse(relaygranttest.Token(t, relaygranttest.Direct(engineID, host, 5432)))
	require.NoError(t, err)
	require.True(t, g.Direct)
	require.Empty(t, g.RelayHost)
	require.True(t, g.Matches(host, 5432))

	relay, err := relaygrant.Parse(relaygranttest.Token(t, relaygranttest.For(engineID, host, 5432)))
	require.NoError(t, err)
	require.False(t, relay.Direct)
	require.Equal(t, controlplane.RelayHosts()[0], relay.RelayHost)
}

func TestMatchesComparesTheCanonicalHostAndThePort(t *testing.T) {
	t.Parallel()
	g := relaygranttest.Grant(t, relaygranttest.For(engineID, host, 5432))
	require.True(t, g.Matches(host, 5432))
	require.True(t, g.Matches(strings.ToUpper(host)+".", 5432))
	require.False(t, g.Matches(host, 6543))
	require.False(t, g.Matches("db.zzzzzzzzzzzzzzzzzzzz.supabase.co", 5432))
}

// A renewal is the same access: the engine refuses a renewed grant for
// another access id, engine, agent, host or port.
func TestRenewsKeepsTheAccess(t *testing.T) {
	t.Parallel()
	old := relaygranttest.Grant(t, relaygranttest.For(engineID, host, 5432))
	next := relaygranttest.For(engineID, host, 5432)
	next.Jti = "0193a1f7-8c52-7b8a-9c3a-9f0000000002"
	next.Limits.OpenConnections = 5
	require.True(t, relaygranttest.Grant(t, next).Renews(old), "a new jti and new limits for the same access")

	for name, f := range map[string]func(*relaygranttest.Claims){
		"another access id": func(c *relaygranttest.Claims) { c.AccessID = "acc1AAAAAAAAAAAAAAAAAA" },
		"another engine":    func(c *relaygranttest.Claims) { c.Sub = "BBBBBBBBBBBBBBBBBBBBBB" },
		"another agent":     func(c *relaygranttest.Claims) { c.Agent = "other_bot" },
		"another host":      func(c *relaygranttest.Claims) { c.Host = "db.zzzzzzzzzzzzzzzzzzzz.supabase.co" },
		"another port":      func(c *relaygranttest.Claims) { c.Port = 6543 },
		"a direct grant":    func(c *relaygranttest.Claims) { c.Aud = controlplane.ConnectAudience },
	} {
		c := relaygranttest.For(engineID, host, 5432)
		f(&c)
		require.False(t, relaygranttest.Grant(t, c).Renews(old), name)
	}
	direct := relaygranttest.Grant(t, relaygranttest.Direct(engineID, host, 5432))
	require.False(t, old.Renews(direct), "a relay grant never renews a direct one")
	require.True(t, relaygranttest.Grant(t, relaygranttest.Direct(engineID, host, 5432)).Renews(direct))
}
