//go:build !staging && !local

package controlplane_test

import (
	"reflect"
	"testing"

	"github.com/basaltdbhq/basaltdb/internal/core/controlplane"
)

// TestTheDefaultBuildIsProduction is the release check's: a build with no
// tag trusts the production hosts and nothing else. The values are
// spelled out here, not read from the profile.
func TestTheDefaultBuildIsProduction(t *testing.T) {
	if !controlplane.DirectGrants() {
		t.Error("a hosted build tells a direct access's grant by the connect audience")
	}
	want := controlplane.ControlPlane{
		Environment:     "production",
		PortalOrigin:    "https://portal.basaltvault.app",
		ConnectURL:      "https://connect.basaltvault.app",
		ConnectAudience: "connect.basaltvault.app",
		RelayHosts:      []string{"db-relay-us.basaltvault.app", "db-relay-eu.basaltvault.app", "db-relay-sea.basaltvault.app"},
		PasskeyRPID:     "basaltvault.app",
		CSP: map[string]string{
			"portal":  "default-src 'self'; connect-src wss://relay.basaltvault.app https://console-api.basaltvault.app; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
			"connect": "default-src 'self'; connect-src https://connect.basaltvault.app; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
		},
		VaultURL: "wss://relay.basaltvault.app",
	}
	if got := controlplane.Current(); !reflect.DeepEqual(got, want) {
		t.Fatalf("the default build's control plane is %+v, want production %+v", got, want)
	}
	if controlplane.PortalHost != "portal.basaltvault.app" {
		t.Fatalf("PortalHost = %q", controlplane.PortalHost)
	}
}
