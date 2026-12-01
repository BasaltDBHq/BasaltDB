package app

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
)

// The engine's wiring hands every tenant reader the same providers: the
// connect probe (and with it the pending setup, the repin and the
// self-removal) and basalt init --remote read a Supabase pooler string's
// project ref, and log in through the pooler as <role>.<ref>.
func TestWiredProvidersReadTheSupabaseRef(t *testing.T) {
	t.Parallel()
	const (
		ref    = "abcdefghijklmnopqrst"
		pooler = "aws-0-eu-central-1.pooler.supabase.com"
	)
	for name, prov := range map[string]setupcode.Providers{
		"connect probe":        wireHandoff(handoffOptions{}).Prober.Providers,
		"basalt init --remote": setupHost{}.Providers(),
	} {
		got := setupcode.ConnTarget(prov, pooler, 6543, "postgres", "postgres."+ref)
		require.Equal(t, ref, got.Tenant, name)
		a := setupcode.Address(got)
		require.NoError(t, a.Check(prov), name)
		require.Equal(t, "basalt_agent_bot."+ref, setupcode.LoginUser(prov, a, "basalt_agent_bot"), name)
		require.Equal(t, "Supabase project "+ref+", database postgres", a.Name(prov), name)
	}
}
