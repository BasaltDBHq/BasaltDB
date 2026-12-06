package setup_test

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/channel"
	"github.com/basaltdbhq/basaltdb/pkg/setup"
)

// The link text is the contract's nine lines, the confirmed address in the
// canonical form ReportReach signs, and an absent tenant an empty last
// line. A LinkAccess signature verifies with VerifyConnectLink for that
// setup and address only, and never as a collect.
func TestVerifyConnectLinkChecksTheEnginesLink(t *testing.T) {
	t.Parallel()
	const id, fp, at = "01a1f78c-52b8-7c3a-9f00-0000000000e1", "734b aaea 804e 1065 4148", "2026-11-20T06:12:00Z"
	a := setup.Target{Host: "AWS-0-eu-central-1.pooler.supabase.com", Port: 5432, Database: "postgres", Tenant: "ABCDEFGHIJKLMNOPQRST"}.Canonical()
	want := "basalt-connect-link.1\nconnect.basaltvault.app\n" + id + "\n" + fp + "\n" + at + "\n" +
		"aws-0-eu-central-1.pooler.supabase.com\n5432\npostgres\nabcdefghijklmnopqrst"
	require.Equal(t, want, setup.ConnectLinkContext+string(setup.ConnectLinkBody(id, fp, at, a)))
	noTenant := setup.Target{Host: "db.example.com", Port: 6543, Database: "app"}
	require.Equal(t, "basalt-connect-link.1\nconnect.basaltvault.app\n"+id+"\n"+fp+"\n"+at+"\ndb.example.com\n6543\napp\n",
		setup.ConnectLinkContext+string(setup.ConnectLinkBody(id, fp, at, noTenant)))

	keys, err := channel.GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	key := keys.PublicKeySPKI()
	sig, err := keys.Sign(channel.SigningContext(setup.ConnectLinkContext), setup.ConnectLinkBody(id, fp, at, a))
	require.NoError(t, err)
	require.NoError(t, setup.VerifyConnectLink(key, sig, id, fp, at, a))
	require.Error(t, setup.VerifyConnectLink(key, sig, id, fp, at, noTenant), "another address")
	other := a
	other.Database = "app"
	require.Error(t, setup.VerifyConnectLink(key, sig, id, fp, at, other), "another database on the same server")
	require.Error(t, setup.VerifyConnectLink(key, sig, "01a1f78c-52b8-7c3a-9f00-0000000000e2", fp, at, a), "another setup")
	require.Error(t, setup.VerifyConnectLink(key, sig, id, "734b aaea 804e 1065 4149", at, a), "another fingerprint")
	require.Error(t, setup.VerifyConnectLink(key, sig, id, fp, "2026-11-20T06:12:01Z", a), "another time")
	require.Error(t, setup.VerifyConnectCollect(key, sig, id, fp, at), "a link signature is no collect signature")

	collect, err := keys.Sign(channel.ContextConnectCollect, setup.ConnectCollectBody(id, fp, at))
	require.NoError(t, err)
	require.Error(t, setup.VerifyConnectLink(key, collect, id, fp, at, a), "a collect signature is no link signature")
	reach, err := keys.Sign(channel.ContextConnectReach, setup.ConnectReachBody(id, fp, at, a, "REACHABLE", ""))
	require.NoError(t, err)
	require.Error(t, setup.VerifyConnectLink(key, reach, id, fp, at, a), "a reach signature is no link signature")
}
