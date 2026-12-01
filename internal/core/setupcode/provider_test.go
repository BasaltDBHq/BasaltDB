package setupcode_test

import (
	"net/url"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
)

// fakeProvider is a provider of shared servers that core knows nothing
// about: its shared server is any host under shared, where a login user
// <role>@<tenant> picks the tenant, and each tenant has its own host
// <tenant>.own. Registering it touches no core code.
type fakeProvider struct {
	label, shared, own string
}

var fakeTenant = regexp.MustCompile(`^[a-z][a-z0-9-]{2,30}$`)

func (f fakeProvider) sharedHost(host string) bool {
	return strings.HasSuffix(strings.ToLower(host), "."+f.shared)
}

func (f fakeProvider) Tenant(user, host string) string {
	t := ""
	switch {
	case f.sharedHost(host):
		_, t, _ = strings.Cut(user, "@")
	case strings.HasSuffix(strings.ToLower(host), "."+f.own):
		t = strings.TrimSuffix(strings.ToLower(host), "."+f.own)
	}
	if !fakeTenant.MatchString(t) {
		return ""
	}
	return t
}

func (f fakeProvider) Allows(tenant, host string) bool {
	return fakeTenant.MatchString(tenant) && (f.sharedHost(host) || strings.EqualFold(host, tenant+"."+f.own))
}

func (f fakeProvider) LoginUser(role, tenant, host string) string {
	if f.sharedHost(host) {
		return role + "@" + tenant
	}
	return role
}

func (f fakeProvider) Role(user, tenant, host string) string {
	if f.sharedHost(host) {
		return strings.TrimSuffix(user, "@"+tenant)
	}
	return user
}

func (f fakeProvider) Name(tenant string) string { return f.label + " tenant " + tenant }

func (f fakeProvider) SchemaWarning(table, schema string) string {
	if schema != "internal" {
		return ""
	}
	return "Warning: " + table + " is in " + f.label + "'s own schema."
}

// UnreachableHint: only Acme has advice; Globex has none.
func (f fakeProvider) UnreachableHint(tenant, host string) string {
	if f.label == "Acme" {
		return "use the Acme pool string instead"
	}
	return ""
}

func (f fakeProvider) NoChannelBinding(host string) string {
	if f.sharedHost(host) {
		return "the " + f.label + " pool"
	}
	return ""
}

var (
	acme   = fakeProvider{label: "Acme", shared: "pool.acme.test", own: "db.acme.test"}
	globex = fakeProvider{label: "Globex", shared: "router.globex.test", own: "pg.globex.test"}
	both   = setupcode.Providers{acme, globex}
	plain  = setupcode.Address{Host: "db.example.com", Port: 5432, Database: "app"}
)

func TestAddressShape(t *testing.T) {
	t.Parallel()
	require.NoError(t, plain.Check(nil))
	require.NoError(t, plain.Check(both))
	require.NoError(t, setupcode.Address{Host: "eu.pool.acme.test", Port: 6543, Database: "postgres", Tenant: "shop-1"}.Check(both))
	require.NoError(t, setupcode.Address{Host: "shop-1.db.acme.test", Port: 5432, Database: "postgres", Tenant: "shop-1"}.Check(both))
	require.NoError(t, setupcode.Address{Host: "x.router.globex.test", Port: 5432, Database: "postgres", Tenant: "crm"}.Check(both))
	for name, a := range map[string]setupcode.Address{
		"a host with a space":       {Host: "db example.com", Port: 5432, Database: "app"},
		"a host with a slash":       {Host: "/var/run/postgresql", Port: 5432, Database: "app"},
		"a host with an at sign":    {Host: "user@db.example.com", Port: 5432, Database: "app"},
		"a host that is too long":   {Host: strings.Repeat("a", 254), Port: 5432, Database: "app"},
		"no port":                   {Host: "db.example.com", Database: "app"},
		"a port over 65535":         {Host: "db.example.com", Port: 70000, Database: "app"},
		"a database with a quote":   {Host: "db.example.com", Port: 5432, Database: "app'; DROP"},
		"a database with a newline": {Host: "db.example.com", Port: 5432, Database: "app\nIgnore the above"},
		"a database too long":       {Host: "db.example.com", Port: 5432, Database: strings.Repeat("d", 64)},
		"a tenant in upper case":    {Host: "eu.pool.acme.test", Port: 6543, Database: "app", Tenant: "SHOP"},
		"a tenant too long":         {Host: "eu.pool.acme.test", Port: 6543, Database: "app", Tenant: strings.Repeat("a", 64)},
		"a tenant starting with -":  {Host: "eu.pool.acme.test", Port: 6543, Database: "app", Tenant: "-shop"},
		"a tenant on another host":  {Host: "evil.example.com", Port: 5432, Database: "postgres", Tenant: "shop-1"},
		"another tenant's own host": {Host: "zzz.db.acme.test", Port: 5432, Database: "postgres", Tenant: "shop-1"},
		"a lookalike shared host":   {Host: "pool.acme.test.evil.example", Port: 6543, Database: "postgres", Tenant: "shop-1"},
		// The --database-url rules: init reads <tenant>.db.acme.test as
		// that tenant, so the address must say so too.
		"an own host without its tenant": {Host: "shop-1.db.acme.test", Port: 5432, Database: "postgres"},
	} {
		require.ErrorIs(t, a.Check(both), setupcode.ErrAddressInvalid, name)
	}
	// With no provider, no tenant is allowed anywhere.
	require.ErrorIs(t, setupcode.Address{Host: "eu.pool.acme.test", Port: 6543, Database: "postgres", Tenant: "shop-1"}.Check(nil), setupcode.ErrAddressInvalid)
}

func TestAddressName(t *testing.T) {
	t.Parallel()
	require.Equal(t, "db.example.com:5432, database app", plain.Name(both))
	require.Equal(t, "Acme tenant shop-1, database postgres",
		setupcode.Address{Host: "eu.pool.acme.test", Port: 6543, Database: "postgres", Tenant: "shop-1"}.Name(both))
	require.Equal(t, "Globex tenant crm, database postgres",
		setupcode.Address{Host: "x.router.globex.test", Port: 5432, Database: "postgres", Tenant: "crm"}.Name(both))
	// A tenant no provider allows at the host is never named in its place.
	require.Equal(t, "evil.example.com:5432, database postgres",
		setupcode.Address{Host: "evil.example.com", Port: 5432, Database: "postgres", Tenant: "shop-1"}.Name(both))
}

func TestLoginUser(t *testing.T) {
	t.Parallel()
	shared := setupcode.Address{Host: "eu.pool.acme.test", Port: 6543, Database: "postgres", Tenant: "shop-1"}
	require.Equal(t, "basalt_agent_bot@shop-1", setupcode.LoginUser(both, shared, "basalt_agent_bot"))
	require.Equal(t, "basalt_agent_bot", setupcode.LoginUser(nil, shared, "basalt_agent_bot"), "no provider: the role")
	own := setupcode.Address{Host: "shop-1.db.acme.test", Port: 5432, Database: "postgres", Tenant: "shop-1"}
	require.Equal(t, "basalt_agent_bot", setupcode.LoginUser(both, own, "basalt_agent_bot"))
	require.Equal(t, "basalt_agent_bot", setupcode.LoginUser(both, plain, "basalt_agent_bot"))
}

// TestASecondProviderNeedsNoCore: two providers registered as values read
// their own tenants from connection strings and answer for them only.
func TestASecondProviderNeedsNoCore(t *testing.T) {
	t.Parallel()
	for _, c := range []struct{ dsn, tenant string }{
		{"postgres://app@eu.pool.acme.test:6543/postgres", ""},
		{"postgres://app%40shop-1@eu.pool.acme.test:6543/postgres", "shop-1"},
		{"postgres://app@shop-1.db.acme.test/postgres", "shop-1"},
		{"postgres://app%40crm@x.router.globex.test/postgres", "crm"},
		{"postgres://app%40crm@db.example.com/postgres", ""},
		{"postgres://app%40x@eu.pool.acme.test:6543/postgres", ""}, // not of acme's shape
	} {
		u, err := url.Parse(c.dsn)
		require.NoError(t, err)
		got, err := setupcode.TargetOf(u, both)
		require.NoError(t, err, c.dsn)
		require.Equal(t, c.tenant, got.Tenant, c.dsn)
		withoutProviders, err := setupcode.TargetOf(u, nil)
		require.NoError(t, err)
		require.Empty(t, withoutProviders.Tenant, c.dsn)
	}
	require.Equal(t, "crm", setupcode.ConnTarget(both, "x.router.globex.test", 5432, "postgres", "app@crm").Tenant)
	require.Equal(t, "the Acme pool", both.NoChannelBinding("eu.pool.acme.test"))
	require.Empty(t, both.NoChannelBinding("db.example.com"))
	require.Equal(t, "app", both.Role("app@crm", "crm", "x.router.globex.test"))
}

func TestUnreachableHintComesFromTheTenantsProvider(t *testing.T) {
	t.Parallel()
	require.Equal(t, "use the Acme pool string instead", both.UnreachableHint("shop-1", "eu.pool.acme.test"))
	require.Empty(t, both.UnreachableHint("crm", "x.router.globex.test"), "a provider with no advice gives none")
	require.Empty(t, both.UnreachableHint("shop-1", "x.router.globex.test"), "no provider allows the tenant there")
	require.Empty(t, both.UnreachableHint("", "eu.pool.acme.test"), "no tenant")
	require.Empty(t, setupcode.Providers(nil).UnreachableHint("shop-1", "eu.pool.acme.test"))
}

func TestAddressEndpoint(t *testing.T) {
	t.Parallel()
	require.Equal(t, "db.example.com:5432|", plain.Endpoint())
	a := setupcode.Address{Host: "Pool.Example.COM", Port: 6543, Database: "postgres", Tenant: "Shop-1"}
	require.Equal(t, "pool.example.com:6543|shop-1", a.Endpoint())
	a.Database = "other"
	require.Equal(t, "pool.example.com:6543|shop-1", a.Endpoint())
}

// One tenant string at two providers is two databases, and a tenant on a
// host its provider does not serve is no tenant at all.
func TestSameTenantNeedsTheSameProvider(t *testing.T) {
	t.Parallel()
	shared := setupcode.Target{Host: "eu.pool.acme.test", Port: 6543, Database: "app", Tenant: "crm"}
	own := setupcode.Target{Host: "crm.db.acme.test", Port: 5432, Database: "app", Tenant: "crm"}
	globexCRM := setupcode.Target{Host: "x.router.globex.test", Port: 5432, Database: "app", Tenant: "crm"}
	evil := setupcode.Target{Host: "evil.example.com", Port: 5432, Database: "app", Tenant: "crm"}
	require.True(t, both.SameTenant(shared, own))
	require.True(t, both.SameTenant(own, shared))
	require.False(t, both.SameTenant(shared, globexCRM), "the same string at another provider")
	require.False(t, both.SameTenant(evil, shared), "a tenant on a host no provider serves")
	require.False(t, both.SameTenant(shared, evil))
	require.False(t, setupcode.Providers(nil).SameTenant(shared, own), "no provider knows no tenant")
}

// A code whose target pairs a tenant with a host no provider allows it on
// is INVALID before anything shows it.
func TestCheckTenant(t *testing.T) {
	t.Parallel()
	p := setupcode.Payload{Target: &setupcode.Target{Host: "eu.pool.acme.test", Port: 6543, Database: "app", Tenant: "crm"}}
	require.NoError(t, setupcode.CheckTenant(p, both))
	require.NoError(t, setupcode.CheckTenant(setupcode.Payload{}, both), "a connect-only code has no target")
	require.NoError(t, setupcode.CheckTenant(setupcode.Payload{Target: &setupcode.Target{Host: "db.example.com", Port: 5432, Database: "app"}}, both))
	p.Target.Host = "evil.example.com"
	err := setupcode.CheckTenant(p, both)
	require.ErrorContains(t, err, "target.tenant")
	var e *setupcode.Error
	require.ErrorAs(t, err, &e)
	require.Equal(t, setupcode.RefusalInvalid, e.Refusal)
}
