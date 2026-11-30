package trustprofile_test

import (
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/require"

	core "github.com/basaltdbhq/basaltdb/internal/core/trustprofile"
	"github.com/basaltdbhq/basaltdb/internal/testkit/trusttest"
	"github.com/basaltdbhq/basaltdb/pkg/trustprofile"
)

const directHost = "db.abcdefghijklmnopqrst.supabase.co"

// On the relay path the roots are the built-in profile's own, never the
// system's.
func TestRelayTrustsTheBuiltInProfilesOwnRootsAlone(t *testing.T) {
	t.Parallel()
	ca, _ := trusttest.Chain(t, directHost)
	set := trusttest.Set(t, map[string][]*x509.Certificate{"supabase": {ca}})
	own := x509.NewCertPool()
	own.AddCert(ca)
	for _, host := range []string{directHost, "AWS-0-eu-central-1.pooler.supabase.com."} {
		rt, ok := core.Relay(host, set)
		require.True(t, ok, host)
		require.Equal(t, "supabase", rt.Profile)
		require.True(t, rt.Roots.Equal(own), "the profile's roots and nothing else")
	}
}

// No built-in profile decides for a host no profile covers, one an
// operator's pin or profile decides for, or one whose built-in an
// operator replaced.
func TestRelayRefusesAHostNoBuiltInProfileDecidesFor(t *testing.T) {
	t.Parallel()
	ca, _ := trusttest.Chain(t, directHost)
	builtins := trusttest.Set(t, map[string][]*x509.Certificate{"supabase": {ca}})
	for _, host := range []string{"db.example.com", "127.0.0.1", "/tmp", ""} {
		_, ok := core.Relay(host, builtins)
		require.False(t, ok, host)
	}
	pin := trusttest.Profile(t, trustprofile.Operator, trustprofile.PinName(directHost), []string{"=" + directHost}, ca)
	_, ok := core.Relay(directHost, trusttest.Set(t, map[string][]*x509.Certificate{"supabase": {ca}}, pin))
	require.False(t, ok, "a pin decides for the host")
	replaced := trusttest.Profile(t, trustprofile.Operator, "supabase", []string{"=" + directHost}, ca)
	_, ok = core.Relay(directHost, trusttest.Set(t, nil, replaced))
	require.False(t, ok, "an operator's profile replaces the built-in")
	_, ok = core.Relay(directHost, nil)
	require.False(t, ok, "no set")
}
