//go:build staging && !local

package controlplane

// The staging control plane (-tags staging): its own portal, connect
// service and relays. Its portal is under basaltvault.app, so its passkeys
// keep the relying party basaltvault.app. No staging Vault host is set, so
// the Vault URL stays production's.
const (
	environment     = "staging"
	portalScheme    = "https"
	portalHost      = "portal-staging.basaltvault.app"
	connectURL      = "https://connect-staging.basaltvault.app"
	connectAudience = "connect-staging.basaltvault.app"
	passkeyRPID     = "basaltvault.app" //nolint:gosec // a relying party id, not a credential
	vaultURL        = "wss://relay.basaltvault.app"
)

var relayHosts = [...]string{"db-relay-staging-us.basaltvault.app", "db-relay-staging-eu.basaltvault.app", "db-relay-staging-asia.basaltvault.app"}
