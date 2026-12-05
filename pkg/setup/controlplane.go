package setup

import "github.com/basaltdbhq/basaltdb/internal/handoff"

// ControlPlane is the control plane the engine module was built for. Its
// JSON names are the fields of the control plane's discovery document. The
// profile is chosen when the module is built, never at run time: no tag is
// production, -tags staging and -tags local their own, so a service built
// with the same tag as the engine trusts the same hosts.
type ControlPlane struct {
	// Environment names the profile: production, staging or local.
	Environment string `json:"environment"`
	// PortalOrigin is the hosted pages' origin.
	PortalOrigin string `json:"portalOrigin"`
	// ConnectURL is the connect service's origin.
	ConnectURL string `json:"connectUrl"`
	// ConnectAudience is the host the engine's signed requests to the
	// connect service name.
	ConnectAudience string `json:"connectAudience"`
	// RelayHosts are the database relay hosts (one per region in production).
	RelayHosts []string `json:"relayHosts"`
	// PasskeyRPID is the relying party of the portal's passkeys.
	PasskeyRPID string `json:"passkeyRpId"`
	// CSP are the portal's content security policies by page: "portal"
	// and "connect".
	CSP map[string]string `json:"csp"`
	// VaultURL is the Vault's base URL.
	VaultURL string `json:"vaultUrl"`
}

// CurrentControlPlane returns a copy of the control plane the engine
// module was built for.
func CurrentControlPlane() ControlPlane { return ControlPlane(handoff.CurrentControlPlane()) }
