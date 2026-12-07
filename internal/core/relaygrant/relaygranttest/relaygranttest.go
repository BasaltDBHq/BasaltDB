// Package relaygranttest mints database relay grants for tests: the claims
// as the connect service writes them, signed ES256 by a throwaway key the
// engine never checks.
package relaygranttest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/basaltdbhq/basaltdb/internal/core/controlplane"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant"
)

// freeConnections is the free plan's open connections.
const freeConnections = 3

// freeBytes is the free plan's bytes per day.
const freeBytes = 1 << 30

// lifetime is a grant's life.
const lifetime = 10 * time.Minute

// AccessID is the access id of every grant For makes: a renewal of it
// keeps it.
const AccessID = "acc0AAAAAAAAAAAAAAAAAA"

// KeyID names the connect service's signing key in a test grant's header.
const KeyID = "connect-test-1"

// Claims are a grant's claims, every one the schema names.
type Claims struct {
	Aud       string            `json:"aud"`
	Sub       string            `json:"sub"`
	Jti       string            `json:"jti"`
	Iat       int64             `json:"iat"`
	Exp       int64             `json:"exp"`
	AccountID string            `json:"accountId"`
	AccessID  string            `json:"accessId"`
	Agent     string            `json:"agent"`
	Protocol  string            `json:"protocol"`
	Host      string            `json:"host"`
	Port      int               `json:"port"`
	Limits    relaygrant.Limits `json:"limits"`
}

// For is a valid grant's claims for engineID's Postgres connections to
// host and port, through the US relay, issued now.
func For(engineID, host string, port int) Claims {
	now := time.Now().Truncate(time.Second)
	return Claims{
		Aud: controlplane.RelayHosts()[0], Sub: engineID, Jti: "0193a1f7-8c52-7b8a-9c3a-9f0000000001",
		Iat: now.Unix(), Exp: now.Add(lifetime).Unix(), AccountID: "acct_test", AccessID: AccessID, Agent: "bot", Protocol: relaygrant.ProtocolPostgres,
		Host: host, Port: port, Limits: relaygrant.Limits{OpenConnections: freeConnections, DailyBytes: freeBytes},
	}
}

// Direct is For for a direct access's grant: its aud is the connect
// service's own audience, which no relay accepts.
func Direct(engineID, host string, port int) Claims {
	c := For(engineID, host, port)
	c.Aud = controlplane.ConnectAudience
	return c
}

// Token is c as a grant token.
func Token(t testing.TB, c Claims) string {
	t.Helper()
	return Signed(t, map[string]any{"typ": relaygrant.TokenType, "kid": KeyID}, toMap(t, c))
}

// Signed is a compact JWS of claims with header's fields added to alg
// ES256 (a header alg replaces it), signed by a throwaway P-256 key.
func Signed(t testing.TB, header map[string]any, claims jwt.MapClaims) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tok := jwt.NewWithClaims(jwt.SigningMethodES256, claims)
	for k, v := range header {
		tok.Header[k] = v
	}
	s, err := tok.SignedString(key)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// Map is c as a claims map, for a test that adds or drops a claim.
func Map(t testing.TB, c Claims) jwt.MapClaims { return toMap(t, c) }

func toMap(t testing.TB, c Claims) jwt.MapClaims {
	t.Helper()
	return jwt.MapClaims{
		"aud": c.Aud, "sub": c.Sub, "jti": c.Jti, "iat": c.Iat, "exp": c.Exp, "accountId": c.AccountID, "accessId": c.AccessID, "agent": c.Agent,
		"protocol": c.Protocol, "host": c.Host, "port": c.Port,
		"limits": map[string]any{"openConnections": c.Limits.OpenConnections, "dailyBytes": c.Limits.DailyBytes},
	}
}

// Grant is c parsed.
func Grant(t testing.TB, c Claims) relaygrant.Grant {
	t.Helper()
	g, err := relaygrant.Parse(Token(t, c))
	if err != nil {
		t.Fatal(err)
	}
	return g
}
