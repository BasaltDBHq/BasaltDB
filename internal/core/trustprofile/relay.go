package trustprofile

import "crypto/x509"

// RelayTrust is how a connection through the database relay verifies its
// host (CONTRACT.md, Database relay, The invariant): only the roots of the
// built-in profile that covers it, never the system's authorities or a
// pin.
type RelayTrust struct {
	// Roots are the built-in profile's own roots, without the system's.
	Roots *x509.CertPool
	// Profile is the built-in profile's name.
	Profile string
}

// Relay is how a connection to host through the database relay verifies
// it, and false when no built-in profile of set decides for host: no
// profile covers it, or the one that does is an operator's (a pin or a
// profile), or a built-in an operator replaced or turned off. Which hosts
// the relay carries, and how a store logs in on them, is the store
// adapter's rule.
func Relay(host string, set *Set) (RelayTrust, bool) {
	p := set.For(host)
	if p == nil || p.Origin != BuiltIn {
		return RelayTrust{}, false
	}
	return RelayTrust{Roots: p.OwnPool(), Profile: p.Name}, true
}
