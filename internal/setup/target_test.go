package setup_test

import (
	"errors"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
	"github.com/basaltdbhq/basaltdb/internal/platform/provider/supabase"
	"github.com/basaltdbhq/basaltdb/internal/setup"
)

// An admin connection passes the target check on the code's host, port and
// database, with fallbacks on that same host and port only.
func TestCheckConnTarget(t *testing.T) {
	t.Parallel()
	p := setupcode.Payload{Target: &setupcode.Target{Host: "db.example.com", Port: 5432, Database: "app"}}
	at := setup.ConnConfig{
		Host: "db.example.com", Port: 5432, Database: "app", User: "admin",
		Fallbacks: []setup.ConnHost{{Host: "DB.example.com", Port: 5432}},
	}
	require.NoError(t, setup.CheckConnTarget(p, at, nil))

	other := at
	other.Database = "other"
	var refusal *setup.SetuprunRefusalError
	require.True(t, errors.As(setup.CheckConnTarget(p, other, nil), &refusal))
	require.Equal(t, setup.SetuprunCodeTargetMismatch, refusal.Code)

	several := at
	several.Fallbacks = []setup.ConnHost{{Host: "replica.example.com", Port: 5432}}
	err := setup.CheckConnTarget(p, several, nil)
	require.ErrorContains(t, err, "several hosts")

	// A connect-only code has no target: any database is the setup's.
	require.NoError(t, setup.CheckConnTarget(setupcode.Payload{}, other, nil))
}

// A code for a provider's tenant matches the tenant's own host and its
// shared host alike, and names the tenant as the provider does.
func TestCheckConnTargetByTenant(t *testing.T) {
	t.Parallel()
	prov := setupcode.Providers{supabase.Provider{}}
	const ref = "abcdefghijklmnopqrst"
	p := setupcode.Payload{Target: &setupcode.Target{Host: "aws-0-eu-central-1.pooler.supabase.com", Port: 6543, Database: "postgres", Tenant: ref}}
	direct := setup.ConnConfig{Host: "db." + ref + ".supabase.co", Port: 5432, Database: "postgres", User: "postgres"}
	require.NoError(t, setup.CheckConnTarget(p, direct, prov))

	other := direct
	other.Host = "db.zzzzzzzzzzzzzzzzzzzz.supabase.co"
	err := setup.CheckConnTarget(p, other, prov)
	require.ErrorContains(t, err, "Supabase project "+ref)
	require.ErrorContains(t, err, "Supabase project zzzzzzzzzzzzzzzzzzzz")

	// Without the provider, the tenant is not read from the connection.
	require.Error(t, setup.CheckConnTarget(p, direct, nil))
}

// otherProvider allows any tenant on its own hosts under other.test only.
type otherProvider struct{}

func (otherProvider) Tenant(string, string) string { return "" }
func (otherProvider) Allows(tenant, host string) bool {
	return tenant != "" && strings.HasSuffix(host, ".other.test")
}
func (otherProvider) LoginUser(role, _, _ string) string    { return role }
func (otherProvider) Role(user, _, _ string) string         { return user }
func (otherProvider) Name(tenant string) string             { return "Other tenant " + tenant }
func (otherProvider) SchemaWarning(string, string) string   { return "" }
func (otherProvider) NoChannelBinding(string) string        { return "" }
func (otherProvider) UnreachableHint(string, string) string { return "" }

// With two providers, each tenant is named by the provider that allows it
// at the target's host, never by the first in the list.
func TestTargetWordsAskTheTenantsProvider(t *testing.T) {
	t.Parallel()
	prov := setupcode.Providers{supabase.Provider{}, otherProvider{}}
	const ref = "abcdefghijklmnopqrst"
	require.Equal(t, "Supabase project "+ref, setup.TargetWords(setupcode.Target{Host: "db." + ref + ".supabase.co", Port: 5432, Database: "postgres", Tenant: ref}, prov))
	require.Equal(t, "Other tenant shop", setup.TargetWords(setupcode.Target{Host: "eu.other.test", Port: 5432, Database: "app", Tenant: "shop"}, prov))
	require.Equal(t, "db.example.com:5432", setup.TargetWords(setupcode.Target{Host: "db.example.com", Port: 5432, Database: "app", Tenant: "shop"}, prov))
}

// A code that pairs a real project's ref with a host of its own matches no
// admin connection: the person would read the project's name while the
// agent connects to the other host.
func TestCheckConnTargetRefusesATenantOnAForeignHost(t *testing.T) {
	t.Parallel()
	prov := setupcode.Providers{supabase.Provider{}, otherProvider{}}
	const ref = "abcdefghijklmnopqrst"
	evil := setupcode.Payload{Target: &setupcode.Target{Host: "evil.example.com", Port: 5432, Database: "postgres", Tenant: ref}}
	admin := setup.ConnConfig{Host: "db." + ref + ".supabase.co", Port: 5432, Database: "postgres", User: "postgres"}
	var refusal *setup.SetuprunRefusalError
	require.True(t, errors.As(setup.CheckConnTarget(evil, admin, prov), &refusal))
	require.Equal(t, setup.SetuprunCodeTargetMismatch, refusal.Code)

	// The same tenant string at two providers is two databases.
	other := setupcode.Target{Host: "eu.other.test", Port: 5432, Database: "postgres", Tenant: ref}
	supa := setupcode.Target{Host: "db." + ref + ".supabase.co", Port: 5432, Database: "postgres", Tenant: ref}
	require.False(t, setup.SameDatabase(other, supa, prov))
	require.False(t, setup.SameDatabase(supa, other, prov))
	require.True(t, setup.SameDatabase(supa, setupcode.Target{Host: "aws-0-eu-central-1.pooler.supabase.com", Port: 6543, Database: "postgres", Tenant: ref}, prov))
}
