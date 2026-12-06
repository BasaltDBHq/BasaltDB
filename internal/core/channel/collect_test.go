package channel

import (
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The collect body is the five lines CONTRACT.md (Connect, The address
// hand-off) pins for the fixtures' setup code, and the shared vector signs
// exactly those bytes.
func TestConnectCollectBody(t *testing.T) {
	t.Parallel()
	body := ConnectCollectBody("01a1f78c-52b8-7c3a-9f00-0000000000e1", "734b aaea 804e 1065 4148", "2026-11-20T06:10:00Z")
	want := "basalt-connect-collect.1\nconnect.basaltvault.app\n01a1f78c-52b8-7c3a-9f00-0000000000e1\n734b aaea 804e 1065 4148\n2026-11-20T06:10:00Z"
	require.Equal(t, want, string(ContextConnectCollect)+string(body))
	found := false
	for _, c := range loadVectors[connectSignatureCase](t, "signature.json", "SIGNATURE") {
		if c.Context != "CONNECT_COLLECT" || c.Expect != "ACCEPT" {
			continue
		}
		require.Equal(t, hex.EncodeToString([]byte(want)), c.Message)
		found = true
	}
	require.True(t, found, "the shared SIGNATURE vectors sign a collect request")
}

// The reach body is the eleven lines CONTRACT.md (Connect, The reach check)
// pins for both of its examples, and the shared vector signs the first.
func TestConnectReachBody(t *testing.T) {
	t.Parallel()
	const id, fp = "01a1f78c-52b8-7c3a-9f00-0000000000e1", "734b aaea 804e 1065 4148"
	body := ConnectReachBody(id, fp, "2026-11-20T06:10:15Z", "aws-0-eu-central-1.pooler.supabase.com", 5432, "postgres", "abcdefghijklmnopqrst", "REACHABLE", "")
	want := "basalt-connect-reach.1\nconnect.basaltvault.app\n" + id + "\n" + fp + "\n2026-11-20T06:10:15Z\n" +
		"aws-0-eu-central-1.pooler.supabase.com\n5432\npostgres\nabcdefghijklmnopqrst\nREACHABLE\n"
	require.Equal(t, want, string(ContextConnectReach)+string(body))
	timeout := ConnectReachBody(id, fp, "2026-11-20T06:10:15Z", "db.example.com", 6543, "app", "", "UNREACHABLE", "TIMEOUT")
	require.True(t, strings.HasSuffix(string(timeout), "\ndb.example.com\n6543\napp\n\nUNREACHABLE\nTIMEOUT"), string(timeout))
	found := false
	for _, c := range loadVectors[connectSignatureCase](t, "signature.json", "SIGNATURE") {
		if c.Context != "CONNECT_REACH" || c.Expect != "ACCEPT" {
			continue
		}
		require.Equal(t, hex.EncodeToString([]byte(want)), c.Message)
		found = true
	}
	require.True(t, found, "the shared SIGNATURE vectors sign a reach report")
}

type connectSignatureCase struct {
	Name      string `json:"name"`
	Context   string `json:"context"`
	PublicKey string `json:"publicKey"`
	Message   string `json:"message"`
	Sig       string `json:"sig"`
	Expect    string `json:"expect"`
}

// The removed body is the collect body's five lines, then the result and
// the reason; a signature over it verifies only under its own context, so
// a collect or reach signature never passes as a removal report.
func TestConnectRemovedBody(t *testing.T) {
	t.Parallel()
	const id, fp, at = "01a1f78c-52b8-7c3a-9f00-0000000000e1", "734b aaea 804e 1065 4148", "2026-11-20T06:20:00Z"
	want := "basalt-connect-removed.1\nconnect.basaltvault.app\n" + id + "\n" + fp + "\n" + at + "\nREMOVED\n"
	require.Equal(t, want, string(ContextConnectRemoved)+string(ConnectRemovedBody(id, fp, at, "REMOVED", "")))
	require.True(t, strings.HasSuffix(string(ConnectRemovedBody(id, fp, at, "KEPT", "OTHER_AGENTS")), "\n"+at+"\nKEPT\nOTHER_AGENTS"))

	keys, err := GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	body := ConnectRemovedBody(id, fp, at, "REMOVED", "")
	sig, err := keys.Sign(ContextConnectRemoved, body)
	require.NoError(t, err)
	require.NoError(t, VerifyKeySignature(keys.PublicKeySPKI(), ContextConnectRemoved, body, sig))
	require.Error(t, VerifyKeySignature(keys.PublicKeySPKI(), ContextConnectReach, body, sig), "another context")
	require.Error(t, VerifyKeySignature(keys.PublicKeySPKI(), ContextConnectRemoved, ConnectRemovedBody("01a1f78c-52b8-7c3a-9f00-0000000000e2", fp, at, "REMOVED", ""), sig), "another setupId")
	collect, err := keys.Sign(ContextConnectCollect, ConnectCollectBody(id, fp, at))
	require.NoError(t, err)
	require.Error(t, VerifyKeySignature(keys.PublicKeySPKI(), ContextConnectRemoved, body, collect), "a collect signature")
}

// The link body is the contract's example (CONTRACT.md, Accounts on the
// connect service, The engine's signed link): the collect body's lines, then
// the confirmed address, nine lines in all, an absent tenant an empty last
// line. A signature over it verifies only for that setup, that address and
// its own context.
func TestConnectLinkBody(t *testing.T) {
	t.Parallel()
	const id, fp, at = "01a1f78c-52b8-7c3a-9f00-0000000000e1", "734b aaea 804e 1065 4148", "2026-11-20T06:12:00Z"
	const host, tenant = "aws-0-eu-central-1.pooler.supabase.com", "abcdefghijklmnopqrst"
	want := strings.Join([]string{"basalt-connect-link.1", "connect.basaltvault.app", id, fp, at, host, "5432", "postgres", tenant}, "\n")
	body := ConnectLinkBody(id, fp, at, host, 5432, "postgres", tenant)
	require.Equal(t, want, string(ContextConnectLink)+string(body))
	noTenant := ConnectLinkBody(id, fp, at, "db.example.com", 6543, "app", "")
	require.True(t, strings.HasSuffix(string(noTenant), "\n"+at+"\ndb.example.com\n6543\napp\n"), string(noTenant))

	keys, err := GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	sig, err := keys.Sign(ContextConnectLink, body)
	require.NoError(t, err)
	require.NoError(t, VerifyKeySignature(keys.PublicKeySPKI(), ContextConnectLink, body, sig))
	require.Error(t, VerifyKeySignature(keys.PublicKeySPKI(), ContextConnectCollect, body, sig), "another context")
	require.Error(t, VerifyKeySignature(keys.PublicKeySPKI(), ContextConnectLink, noTenant, sig), "another address")
	require.Error(t, VerifyKeySignature(keys.PublicKeySPKI(), ContextConnectLink,
		ConnectLinkBody("01a1f78c-52b8-7c3a-9f00-0000000000e2", fp, at, host, 5432, "postgres", tenant), sig), "another setupId")
	collect, err := keys.Sign(ContextConnectCollect, ConnectCollectBody(id, fp, at))
	require.NoError(t, err)
	require.Error(t, VerifyKeySignature(keys.PublicKeySPKI(), ContextConnectLink, body, collect), "a collect signature")
}

// The renewal body is the contract's example (CONTRACT.md, Renewing a relay
// grant): the context line, the audience, the grant's jti and the time, with
// nothing after the time; it verifies only under its own context.
func TestConnectRenewBody(t *testing.T) {
	t.Parallel()
	const jti, at = "01a1f78c-52b8-7c3a-9f00-0000000000f1", "2026-12-02T06:00:00Z"
	want := "basalt-connect-renew.1\nconnect.basaltvault.app\n" + jti + "\n" + at
	require.Equal(t, want, string(ContextConnectRenew)+string(ConnectRenewBody(jti, at)))

	keys, err := GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	body := ConnectRenewBody(jti, at)
	sig, err := keys.Sign(ContextConnectRenew, body)
	require.NoError(t, err)
	require.NoError(t, VerifyKeySignature(keys.PublicKeySPKI(), ContextConnectRenew, body, sig))
	require.Error(t, VerifyKeySignature(keys.PublicKeySPKI(), ContextConnectCollect, body, sig), "another context")
	require.Error(t, VerifyKeySignature(keys.PublicKeySPKI(), ContextConnectRenew, ConnectRenewBody("01a1f78c-52b8-7c3a-9f00-0000000000f2", at), sig), "another grant")
}

// The bytes the engine signs to answer the database relay's challenge
// (CONTRACT.md, Database relay, The socket), as a fixed vector the relay
// service checks its own verifier against: the context line, the challenge
// (bytes 0 to 31, base64url), the grant's jti and the relay host, one per line,
// with nothing after the host.
func TestDBRelayAuthVector(t *testing.T) {
	t.Parallel()
	const (
		challenge = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
		grantID   = "0193a1f7-8c52-7b8a-9c3a-9f0000000001"
		relayHost = "db-relay-us.basaltvault.app"
		want      = "626173616c742d64622d72656c61792d617574682e310a" +
			"41414543417751464267634943516f4c4441304f4478415245684d554652595847426b61477877644868380a" +
			"30313933613166372d386335322d376238612d396333612d3966303030303030303030310a" +
			"64622d72656c61792d75732e626173616c747661756c742e617070"
	)
	signed := append([]byte(ContextDBRelayAuth), DBRelayAuthBody(challenge, grantID, relayHost)...)
	require.Equal(t, want, hex.EncodeToString(signed))

	keys, err := GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	body := DBRelayAuthBody(challenge, grantID, relayHost)
	sig, err := keys.Sign(ContextDBRelayAuth, body)
	require.NoError(t, err)
	require.NoError(t, VerifyKeySignature(keys.PublicKeySPKI(), ContextDBRelayAuth, body, sig))
	require.Error(t, VerifyKeySignature(keys.PublicKeySPKI(), ContextDBRelayAuth, DBRelayAuthBody(challenge, grantID, "db-relay-eu.basaltvault.app"), sig), "another relay")
	require.Error(t, VerifyKeySignature(keys.PublicKeySPKI(), ContextConnectCollect, body, sig), "another context")
}
