//go:build staging && !local

package controlplane

// The staging control plane (-tags staging): its own portal, connect
// service and relay. Its portal is under basaltvault.app, so its passkeys
// keep the relying party basaltvault.app. Its Vault is production's host
// with a -staging suffix.
const (
	environment     = "staging"
	portalScheme    = "https"
	portalHost      = "portal-staging.basaltvault.app"
	connectURL      = "https://connect-staging.basaltvault.app"
	connectAudience = "connect-staging.basaltvault.app"
	passkeyRPID     = "basaltvault.app" //nolint:gosec // a relying party id, not a credential
	vaultURL        = "wss://relay-staging.basaltvault.app"
	consoleAPIURL   = "https://console-api-staging.basaltvault.app"
)

// Staging has one relay and no regions.
var relayHosts = [...]string{"db-relay-staging.basaltvault.app"}
