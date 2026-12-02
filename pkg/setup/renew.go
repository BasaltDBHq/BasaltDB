package setup

import "github.com/basaltdbhq/basaltdb/internal/core/channel"

// This file is the engine's side of the renewal of a database relay grant
// (CONTRACT.md, Accounts on the connect service, Renewing a relay grant):
// the text the engine signs, which the connect service verifies. Each is a
// forward to the function the engine signs with, so the two cannot drift.

// ConnectRenewContext is the signing context of a RenewRelayGrant request.
const ConnectRenewContext = string(channel.ContextConnectRenew)

// ConnectRenewBody is what follows ConnectRenewContext in a RenewRelayGrant
// signature: the audience, the grant's jti and the time (RFC 3339 UTC,
// whole seconds), one per line, with nothing after the time. The request's
// target is not signed.
func ConnectRenewBody(jti, at string) []byte { return channel.ConnectRenewBody(jti, at) }

// VerifyConnectRenew checks a RenewRelayGrant signature (64 bytes r || s)
// by the engine key engineKey (91-byte P-256 SPKI DER), over
// ConnectRenewBody. It returns nil for a valid signature.
func VerifyConnectRenew(engineKey, signature []byte, jti, at string) error {
	return channel.VerifyKeySignature(engineKey, channel.ContextConnectRenew, channel.ConnectRenewBody(jti, at), signature)
}
