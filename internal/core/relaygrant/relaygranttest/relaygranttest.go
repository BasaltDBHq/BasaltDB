// Package relaygranttest mints database relay grants for tests: the
// payload as the connect service writes it, signed by a throwaway key the
// engine never checks.
package relaygranttest

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"testing"
	"time"

	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant"
)

// sigBytes is a P-256 signature, r || s.
const sigBytes = 64

// freeConnections is the free plan's open connections.
const freeConnections = 3

// freeBytes is the free plan's bytes per day.
const freeBytes = 1 << 30

// lifetime is a grant's life.
const lifetime = 24 * time.Hour

// Payload is a grant's payload, every field the schema names.
type Payload struct {
	Format    int               `json:"format"`
	RelayHost string            `json:"relayHost"`
	AccountID string            `json:"accountId"`
	EngineID  string            `json:"engineId"`
	Host      string            `json:"host"`
	Port      int               `json:"port"`
	IssuedAt  string            `json:"issuedAt"`
	ExpiresAt string            `json:"expiresAt"`
	GrantID   string            `json:"grantId"`
	Limits    relaygrant.Limits `json:"limits"`
}

// For is a valid payload for engineID's connections to host and port,
// through the US relay, issued now.
func For(engineID, host string, port int) Payload {
	now := time.Now().UTC().Truncate(time.Second)
	return Payload{
		Format: 1, RelayHost: relaygrant.RelayHosts[0], AccountID: "acct_test", EngineID: engineID,
		Host: host, Port: port, IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(lifetime).Format(time.RFC3339),
		GrantID: "0193a1f7-8c52-7b8a-9c3a-9f0000000001", Limits: relaygrant.Limits{OpenConnections: freeConnections, DailyBytes: freeBytes},
	}
}

// Token is p as a grant token.
func Token(t testing.TB, p Payload) string {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return RawToken(t, raw)
}

// RawToken is a grant token whose payload is raw, as given.
func RawToken(t testing.TB, raw []byte) string {
	t.Helper()
	sig := make([]byte, sigBytes)
	if _, err := rand.Read(sig); err != nil {
		t.Fatal(err)
	}
	return relaygrant.Prefix + base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// Grant is p parsed.
func Grant(t testing.TB, p Payload) relaygrant.Grant {
	t.Helper()
	g, err := relaygrant.Parse(Token(t, p))
	if err != nil {
		t.Fatal(err)
	}
	return g
}
