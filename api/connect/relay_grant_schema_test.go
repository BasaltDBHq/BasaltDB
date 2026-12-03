package connectcontract_test

import (
	"bytes"
	"encoding/json"
	"os"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
	"github.com/stretchr/testify/require"
)

// relayGrantSchema compiles relay-grant.schema.json.
func relayGrantSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	raw, err := os.ReadFile("relay-grant.schema.json")
	require.NoError(t, err)
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	require.NoError(t, err)
	c := jsonschema.NewCompiler()
	c.DefaultDraft(jsonschema.Draft2020)
	const url = "relay-grant.schema.json"
	require.NoError(t, c.AddResource(url, doc))
	s, err := c.Compile(url)
	require.NoError(t, err)
	return s
}

// grantClaims are a valid grant's claims with aud set to aud.
func grantClaims(t *testing.T, aud any) any {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"aud": aud, "sub": "AAAAAAAAAAAAAAAAAAAAAA", "jti": "0193a1f7-8c52-7b8a-9c3a-9f0000000001",
		"iat": 1764633600, "exp": 1764720000, "accountId": "acct_1", "accessId": "BBBBBBBBBBBBBBBBBBBBBB",
		"agent": "claude", "protocol": "POSTGRES", "host": "db.example.com", "port": 5432,
		"limits": map[string]any{"openConnections": 3, "dailyBytes": 1 << 30},
	})
	require.NoError(t, err)
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	require.NoError(t, err)
	return inst
}

// The schema fixes aud's shape, a lowercase host name; which hosts an
// engine dials is its build's control plane, checked in code. So every
// profile's relay host is valid here, and a malformed one is not.
func TestRelayGrantAudIsAHostName(t *testing.T) {
	s := relayGrantSchema(t)
	for _, host := range []string{
		"db-relay-us.basaltvault.app", "db-relay-eu.basaltvault.app", "db-relay-sea.basaltvault.app", // production
		"db-relay-staging.basaltvault.app", // staging
		"localhost",                        // local
	} {
		require.NoError(t, s.Validate(grantClaims(t, host)), host)
	}
	for name, aud := range map[string]any{
		"empty":          "",
		"upper case":     "DB-RELAY-US.basaltvault.app",
		"with a port":    "db-relay-us.basaltvault.app:443",
		"with a scheme":  "wss://db-relay-us.basaltvault.app",
		"with a path":    "db-relay-us.basaltvault.app/x",
		"a leading dash": "-db.basaltvault.app",
		"an array":       []string{"db-relay-us.basaltvault.app"},
	} {
		require.Error(t, s.Validate(grantClaims(t, aud)), name)
	}
}
