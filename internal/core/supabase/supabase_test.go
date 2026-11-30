package supabase_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/supabase"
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
