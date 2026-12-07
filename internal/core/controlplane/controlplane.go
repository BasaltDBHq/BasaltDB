// Package controlplane is the control plane this engine trusts: the
// portal's origin, the connect service's URL and audience, the database
// relay hosts, the passkey relying party, the portal's content security
// policies and the Vault's URL. Every other package reads them from here.
//
// The values are compiled in and chosen at build time only, by build tag:
// production.go (no tag, what every release is built with), staging.go
// (-tags staging) and local.go (-tags local). No environment variable, flag
// or setting changes them at run time: they are constants, and Current
// hands out a copy. (engine.json's vaultUrl and relayUrl still replace the
// Vault's and a relay's URL for development and tests, and only with a
// ws:// URL on a loopback address; the profile itself does not change.)
package controlplane

import "slices"

// The pages a content security policy is named by in CSP.
const (
	// PagePortal is every portal page but the connect page: the approval,
	// revert, plugin and passkey pages, which reach the Vault.
	PagePortal = "portal"
	// PageConnect is the portal's connect page, which reaches the connect
	// service.
	PageConnect = "connect"
)

// The profile's values, as constants for the callers that build another
// constant from one.
const (
	// Environment names the profile: production, staging or local.
	Environment = environment
	// PortalOrigin is the hosted pages' origin (CONTRACT.md, Page
	// origins), with its scheme.
	PortalOrigin = portalScheme + "://" + PortalHost
	// PortalHost is the portal's host as people read it in a message,
	// with its port when it has one.
	PortalHost = portalHost
	// ConnectURL is the connect service's origin, with its scheme.
	ConnectURL = connectURL
	// ConnectAudience is the connect service's host, the audience every
	// signed request from the engine to it names.
	ConnectAudience = connectAudience
	// PasskeyRPID is the relying party of the portal's passkeys.
	PasskeyRPID = passkeyRPID
	// VaultURL is the Vault's base URL.
	VaultURL = vaultURL
	// ConsoleAPIURL is the console API's origin, with its scheme: the
	// approval, revert, plugin approval and passkey registration pages on
	// the portal ask it who is signed in and whether that account owns the
	// request's access (CONTRACT.md, The portal's account check).
	ConsoleAPIURL = consoleAPIURL
	// PortalCSP is the policy the portal serves its pages with: they
	// reach the Vault and the console API only, and each page's own meta
	// policy decides which of the two it may.
	PortalCSP = "default-src 'self'; connect-src " + VaultURL + " " + ConsoleAPIURL + "; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
	// ConnectPageCSP is the connect page's policy: it reaches the connect
	// service only.
	ConnectPageCSP = "default-src 'self'; connect-src " + ConnectURL + "; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

// ControlPlane is the whole profile as one value. Its JSON names are the
// fields of the control plane's discovery document.
type ControlPlane struct {
	Environment     string            `json:"environment"`
	PortalOrigin    string            `json:"portalOrigin"`
	ConnectURL      string            `json:"connectUrl"`
	ConnectAudience string            `json:"connectAudience"`
	RelayHosts      []string          `json:"relayHosts"`
	PasskeyRPID     string            `json:"passkeyRpId"`
	CSP             map[string]string `json:"csp"`
	VaultURL        string            `json:"vaultUrl"`
}

// Current is the profile this binary was built with. Each call returns a
// new copy, so a caller that changes it changes nothing else.
func Current() ControlPlane {
	return ControlPlane{
		Environment:     Environment,
		PortalOrigin:    PortalOrigin,
		ConnectURL:      ConnectURL,
		ConnectAudience: ConnectAudience,
		RelayHosts:      RelayHosts(),
		PasskeyRPID:     PasskeyRPID,
		CSP:             map[string]string{PagePortal: PortalCSP, PageConnect: ConnectPageCSP},
		VaultURL:        VaultURL,
	}
}

// RelayHosts returns a copy of the database relay hosts: one per region in
// production, one in staging and local.
// The first is the one the web-only check asks for.
func RelayHosts() []string { return slices.Clone(relayHosts[:]) }

// IsRelayHost reports whether host is one of the relay hosts.
func IsRelayHost(host string) bool { return slices.Contains(relayHosts[:], host) }

// DirectGrants reports whether a grant's audience tells a direct access's
// grant from a relay grant: false in a build whose connect audience is
// also a relay host (the local profile, where both are localhost), where
// every grant is read as a relay grant.
func DirectGrants() bool { return !IsRelayHost(ConnectAudience) }
