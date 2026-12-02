package setup_test

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/pkg/setup"
)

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
