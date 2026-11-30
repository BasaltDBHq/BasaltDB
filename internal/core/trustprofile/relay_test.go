package trustprofile_test

import (
	"crypto/x509"
	"testing"

	"github.com/stretchr/testify/require"

	core "github.com/basaltdbhq/basaltdb/internal/core/trustprofile"
	"github.com/basaltdbhq/basaltdb/internal/testkit/trusttest"
	"github.com/basaltdbhq/basaltdb/pkg/trustprofile"
)

const (
	directHost = "db.abcdefghijklmnopqrst.supabase.co"
	poolerHost = "aws-0-eu-central-1.pooler.supabase.com"
)

// On the relay path the roots are the built-in profile's own, never the
// system's, and channel binding follows the host's shape: required on a
// project's own host, off on the pooler, which does not offer it.
func TestRelayTrustsTheBuiltInProfilesOwnRootsAlone(t *testing.T) {
	t.Parallel()
	ca, _ := trusttest.Chain(t, directHost)
	set := trusttest.Set(t, map[string][]*x509.Certificate{"supabase": {ca}})
	own := x509.NewCertPool()
	own.AddCert(ca)

	rt, ok := core.Relay(directHost, set)
	require.True(t, ok)
	require.Equal(t, core.BindingRequire, rt.Binding)
	require.True(t, rt.Roots.Equal(own), "the profile's roots and nothing else")

	rt, ok = core.Relay("AWS-0-eu-central-1.pooler.supabase.com.", set)
	require.True(t, ok)
	require.Equal(t, core.BindingDisable, rt.Binding)
	require.True(t, rt.Roots.Equal(own))
}

// The relay carries only hosts a built-in profile covers and the relay
// serves: not RDS, not another Supabase name, not a host an operator's pin
// or profile decides for, not a built-in an operator turned off.
func TestRelayRefusesEveryOtherHost(t *testing.T) {
	t.Parallel()
	ca, _ := trusttest.Chain(t, directHost)
	builtins := trusttest.Set(t, map[string][]*x509.Certificate{"supabase": {ca}})
	for _, host := range []string{
		"db.example.com", "mydb.abc123.us-east-1.rds.amazonaws.com", "abcdefghijklmnopqrst.supabase.co",
		"api.supabase.com", "db.abcdefghijklmnopqrst.supabase.co.evil.example", "127.0.0.1", "/tmp", "",
	} {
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
