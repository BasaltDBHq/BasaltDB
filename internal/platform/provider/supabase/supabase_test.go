package supabase_test

import (
	"net/url"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
	"github.com/basaltdbhq/basaltdb/internal/platform/provider/supabase"
)

func TestPoolerHost(t *testing.T) {
	t.Parallel()
	for host, want := range map[string]bool{
		"aws-0-eu-central-1.pooler.supabase.com": true,
		"aws-0-eu-central-1.pooler.supabase.co":  true,
		"AWS-0-X.Pooler.Supabase.CO":             true,
		"aws-0-x.pooler.supabase.co.":            true,
		"pooler.supabase.com":                    false,
		"evilpooler.supabase.com":                false,
		"aws-0-x.pooler.supabase.com.evil.test":  false,
		"aws-0-x.pooler.supabase.cod":            false,
		"db.abcdefghijklmnopqrst.supabase.co":    false,
		"":                                       false,
	} {
		require.Equal(t, want, supabase.PoolerHost(host), host)
	}
}

func TestDirectHost(t *testing.T) {
	t.Parallel()
	for host, want := range map[string]bool{
		"db.abcdefghijklmnopqrst.supabase.co":      true,
		"DB.ABCDEFGHIJKLMNOPQRST.Supabase.Co.":     true,
		"db.abcdefghijklmnopqrs.supabase.co":       false,
		"db.abcdefghijklmnopqrst.supabase.com":     false,
		"x.db.abcdefghijklmnopqrst.supabase.co":    false,
		"db.abcdefghijklmnopqrst.supabase.co.evil": false,
		"abcdefghijklmnopqrst.supabase.co":         false,
		"aws-0-eu-central-1.pooler.supabase.com":   false,
		"db.abcdefghij-lmnopqrst.supabase.co":      false,
		"":                                         false,
	} {
		require.Equal(t, want, supabase.DirectHost(host), host)
	}
}

const (
	ref    = "abcdefghijklmnopqrst"
	pooler = "aws-0-eu-central-1.pooler.supabase.com"
	direct = "db." + ref + ".supabase.co"
)

var prov = setupcode.Providers{supabase.Provider{}}

// TestAddressThroughSupabase: a Supabase address is checked, named and
// logged into as it was when core knew Supabase itself.
func TestAddressThroughSupabase(t *testing.T) {
	t.Parallel()
	require.NoError(t, setupcode.Address{Host: pooler, Port: 6543, Database: "postgres", Tenant: ref}.Check(prov))
	require.NoError(t, setupcode.Address{Host: direct, Port: 5432, Database: "postgres", Tenant: ref}.Check(prov))
	for name, a := range map[string]setupcode.Address{
		"a ref of 19 characters": {Host: pooler, Port: 6543, Database: "app", Tenant: "abcdefghijklmnopqrs"},
		"a ref with a dash":      {Host: pooler, Port: 6543, Database: "app", Tenant: "abcdefghij-lmnopqrs"},
		"a ref on another host":  {Host: "evil.example.com", Port: 5432, Database: "postgres", Tenant: ref},
		"another project's host": {Host: "db.zzzzzzzzzzzzzzzzzzzz.supabase.co", Port: 5432, Database: "postgres", Tenant: ref},
		"a lookalike pooler":     {Host: "pooler.supabase.com.evil.example", Port: 6543, Database: "postgres", Tenant: ref},
		// init reads db.<ref>.supabase.co as that project, so the address
		// must say so too.
		"a project's host without its ref": {Host: direct, Port: 5432, Database: "postgres"},
	} {
		require.ErrorIs(t, a.Check(prov), setupcode.ErrAddressInvalid, name)
	}
	require.Equal(t, "Supabase project "+ref+", database postgres",
		setupcode.Address{Host: direct, Port: 5432, Database: "postgres", Tenant: ref}.Name(prov))
}

func TestLoginUser(t *testing.T) {
	t.Parallel()
	a := setupcode.Address{Host: pooler, Port: 6543, Database: "postgres", Tenant: ref}
	require.Equal(t, "basalt_agent_bot."+ref, setupcode.LoginUser(prov, a, "basalt_agent_bot"))
	poolerCo := setupcode.Address{Host: "aws-0-eu-central-1.pooler.supabase.co", Port: 6543, Database: "postgres", Tenant: ref}
	require.NoError(t, poolerCo.Check(prov), "the pooler's .co name is the pooler too")
	require.Equal(t, "basalt_agent_bot."+ref, setupcode.LoginUser(prov, poolerCo, "basalt_agent_bot"))
	lookalike := setupcode.Address{Host: "evilpooler.supabase.co", Port: 6543, Database: "postgres", Tenant: ref}
	require.Equal(t, "basalt_agent_bot", setupcode.LoginUser(prov, lookalike, "basalt_agent_bot"))
	d := setupcode.Address{Host: direct, Port: 5432, Database: "postgres", Tenant: ref}
	require.Equal(t, "basalt_agent_bot", setupcode.LoginUser(prov, d, "basalt_agent_bot"))
	require.Equal(t, "basalt_agent_bot", supabase.Provider{}.Role("basalt_agent_bot."+ref, ref, pooler))
}

func TestTenantFromConnectionString(t *testing.T) {
	t.Parallel()
	for dsn, want := range map[string]string{
		"postgres://postgres." + ref + "@" + pooler + ":6543/postgres": ref,
		"postgres://postgres@" + direct + "/postgres":                  ref,
		"postgres://postgres@" + strings.ToUpper(direct) + "/postgres": ref,
		"postgres://postgres@" + pooler + ":6543/postgres":             "",
		"postgres://postgres.short@" + pooler + ":6543/postgres":       "",
		"postgres://postgres." + ref + "@db.example.com/postgres":      "",
	} {
		u, err := url.Parse(dsn)
		require.NoError(t, err)
		got, err := setupcode.TargetOf(u, prov)
		require.NoError(t, err, dsn)
		require.Equal(t, want, got.Tenant, dsn)
	}
}

func TestSchemaWarningAndPooler(t *testing.T) {
	t.Parallel()
	p := supabase.Provider{}
	require.Equal(t, "Warning: auth.users is in Supabase's own auth schema. An agent there can reach your users' accounts or files: run this only if you are sure.",
		p.SchemaWarning("auth.users", "auth"))
	require.NotEmpty(t, p.SchemaWarning("storage.objects", "storage"))
	require.Empty(t, p.SchemaWarning("crm.deals", "crm"))
	require.Equal(t, "the Supabase pooler", p.NoChannelBinding(pooler))
	require.Empty(t, p.NoChannelBinding(direct))
}

func TestUnreachableHint(t *testing.T) {
	t.Parallel()
	want := "open the same link again and paste your Supabase project's pooler connection string (Connect, Session pooler) instead"
	require.Equal(t, want, supabase.Provider{}.UnreachableHint(ref, direct))
	require.Equal(t, want, prov.UnreachableHint(ref, pooler))
	require.Empty(t, prov.UnreachableHint(ref, "db.example.com"))
}
