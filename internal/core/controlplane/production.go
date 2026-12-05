//go:build !staging && !local

package controlplane

// The production control plane: what a build with no tag, and so every
// release, trusts.
const (
	environment     = "production"
	portalScheme    = "https"
	portalHost      = "portal.basaltvault.app"
	connectURL      = "https://connect.basaltvault.app"
	connectAudience = "connect.basaltvault.app"
	// passkeyRPID never changes: registered passkeys depend on it.
	passkeyRPID = "basaltvault.app" //nolint:gosec // a relying party id, not a credential
	vaultURL    = "wss://relay.basaltvault.app"
)

var relayHosts = [...]string{"db-relay-us.basaltvault.app", "db-relay-eu.basaltvault.app", "db-relay-sea.basaltvault.app"}
