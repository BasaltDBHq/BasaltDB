package setup_test

import (
	"context"
	"encoding/base64"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/channel"
	"github.com/basaltdbhq/basaltdb/internal/core/connecthandoff"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant/relaygranttest"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
	"github.com/basaltdbhq/basaltdb/internal/handoff"
	"github.com/basaltdbhq/basaltdb/pkg/setup"
)

// renewService records the RenewRelayGrant request the engine sends.
type renewService struct {
	handoff.SetupService
	got connecthandoff.RenewRequest
}

func (s *renewService) RenewRelayGrant(_ context.Context, req connecthandoff.RenewRequest) (string, error) {
	s.got = req
	return "", nil
}

// The renewal text is the contract's four lines, and a renewal the engine
// signs verifies with the connect service's VerifyConnectRenew; another
// grant id or time does not.
func TestVerifyConnectRenewChecksTheEnginesRenewal(t *testing.T) {
	t.Parallel()
	const jti, at = "01a1f78c-52b8-7c3a-9f00-0000000000f1", "2026-12-02T06:00:00Z"
	require.Equal(t, "basalt-connect-renew.1\nconnect.basaltvault.app\n"+jti+"\n"+at, setup.ConnectRenewContext+string(setup.ConnectRenewBody(jti, at)))

	keys, err := channel.GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	now := time.Date(2026, 12, 2, 6, 0, 0, 0, time.UTC)
	c := relaygranttest.For(channel.EngineIDOf(keys.PublicKeySPKI()), "aws-0-eu-west-1.pooler.supabase.com", 6543)
	svc := &renewService{}
	_, err = handoff.NewClient(svc, keys, func() time.Time { return now }).Renew(context.Background(), relaygranttest.Token(t, c),
		setupcode.Address{Host: "AWS-0-eu-west-1.pooler.supabase.com", Port: 6543, Database: "postgres"})
	require.NoError(t, err)
	require.Equal(t, at, svc.got.Time)
	require.Equal(t, "aws-0-eu-west-1.pooler.supabase.com", svc.got.Target.Host, "the target is sent in its canonical form")

	b64 := base64.RawURLEncoding
	key, err := b64.DecodeString(svc.got.EnginePublicKey)
	require.NoError(t, err)
	sig, err := b64.DecodeString(svc.got.Signature)
	require.NoError(t, err)
	require.NoError(t, setup.VerifyConnectRenew(key, sig, c.Jti, at))
	require.Error(t, setup.VerifyConnectRenew(key, sig, "01a1f78c-52b8-7c3a-9f00-0000000000f2", at), "another grant")
	require.Error(t, setup.VerifyConnectRenew(key, sig, c.Jti, "2026-12-02T06:00:01Z"), "another time")
	require.Error(t, setup.VerifyConnectCollect(key, sig, c.Jti, "", at), "a renewal signature is no collect signature")
}
