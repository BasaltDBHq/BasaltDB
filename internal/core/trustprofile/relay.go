package trustprofile

import (
	"crypto/x509"

	"github.com/basaltdbhq/basaltdb/internal/core/supabase"
)

// The channel_binding values the database relay path sets.
const (
	// BindingRequire: the host offers SCRAM-SHA-256-PLUS, and a login
	// without it fails.
	BindingRequire = "require"
	// BindingDisable: the host does not offer it, and verify-full alone
	// guards the connection.
	BindingDisable = "disable"
)

// supabaseProfile is the built-in profile of Supabase's hosts.
const supabaseProfile = "supabase"

// RelayTrust is how a connection through the database relay verifies its
// host (CONTRACT.md, Database relay, The invariant): only the roots of the
// built-in profile that covers it, never the system's authorities or a
// pin, and channel binding chosen from the host's shape, never probed.
type RelayTrust struct {
	// Roots are the built-in profile's own roots, without the system's.
	Roots *x509.CertPool
	// Binding is the channel_binding the connection sets: BindingRequire
	// or BindingDisable.
	Binding string
}

// Relay is how a connection to host through the database relay verifies
// it, and false when the relay may not carry host: no profile of set
// covers it, the one that does is not built in (an operator's pin or
// profile, or a built-in an operator replaced or turned off), or the host
// is not one the relay serves. In the first version that is Supabase
// alone: a project's own host db.<ref>.supabase.co, which offers channel
// binding, and its pooler, which does not.
func Relay(host string, set *Set) (RelayTrust, bool) {
	p := set.For(host)
	if p == nil || p.Origin != BuiltIn || p.Name != supabaseProfile {
		return RelayTrust{}, false
	}
	switch {
	case supabase.DirectHost(host):
		return RelayTrust{Roots: p.OwnPool(), Binding: BindingRequire}, true
	case supabase.PoolerHost(host):
		return RelayTrust{Roots: p.OwnPool(), Binding: BindingDisable}, true
	}
	return RelayTrust{}, false
}
