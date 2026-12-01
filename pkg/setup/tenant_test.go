package setup_test

import (
	"crypto/rand"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
	"github.com/basaltdbhq/basaltdb/internal/platform/postgres/guard"
	"github.com/basaltdbhq/basaltdb/pkg/setup"
)

// A code that pairs a real Supabase project's ref with a host of its own
// is INVALID: the page would name the project while the agent connects to
// that host. The same code on the project's own pooler is described.
func TestDescribeRefusesATenantOnAForeignHost(t *testing.T) {
	t.Parallel()
	const ref = "abcdefghijklmnopqrst"
	code := func(host string) string {
		id, expires, err := setupcode.NewSetupID(time.Now(), rand.Reader)
		require.NoError(t, err)
		verifier, err := setupcode.NewVerifier("not-a-real-password")
		require.NoError(t, err)
		c, err := setupcode.Encode(setupcode.Payload{
			Format: setupcode.Format, SetupID: id, Kind: setupcode.KindInstall, Prefix: "basalt",
			Target: &setupcode.Target{Host: host, Port: 6543, Database: "postgres", Tenant: ref},
			Guard:  setupcode.Guard{From: 0, To: guard.LatestVersion()}, Build: "1.0.0", ExpiresAt: expires,
			Agent: &setupcode.Agent{Name: "bot", Write: []string{"public.leads"}, Verifier: verifier, StatementTimeoutMs: 30000},
		})
		require.NoError(t, err)
		return c
	}
	desc, err := setup.Describe(request(code("aws-0-eu-central-1.pooler.supabase.com")))
	require.NoError(t, err)
	require.Equal(t, ref, desc.Target.Tenant)

	_, err = setup.Describe(request(code("evil.example.com")))
	require.Equal(t, "INVALID", codeOf(t, err))
}
