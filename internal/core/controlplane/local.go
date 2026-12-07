//go:build local && !staging

package controlplane

// The local control plane (-tags local): the portal, the connect service,
// the database relay and the Vault running on this machine. Building with
// both staging and local selects no profile and does not compile.
const (
	environment     = "local"
	portalScheme    = "http"
	portalHost      = "localhost:8788"
	connectURL      = "http://localhost:8790"
	connectAudience = "localhost"
	passkeyRPID     = "localhost" //nolint:gosec // a relying party id, not a credential
	vaultURL        = "ws://localhost:8789"
	consoleAPIURL   = "http://localhost:8080"
)

var relayHosts = [...]string{"localhost"}
