//go:build staging && !local

package controlplane_test

import (
	"reflect"
	"testing"

	"github.com/basaltdbhq/basaltdb/internal/core/controlplane"
)

func TestTheStagingBuildIsStaging(t *testing.T) {
	if !controlplane.DirectGrants() {
		t.Error("a hosted build tells a direct access's grant by the connect audience")
	}
	want := controlplane.ControlPlane{
		Environment:     "staging",
		PortalOrigin:    "https://portal-staging.basaltvault.app",
		ConnectURL:      "https://connect-staging.basaltvault.app",
		ConnectAudience: "connect-staging.basaltvault.app",
		RelayHosts:      []string{"db-relay-staging.basaltvault.app"},
		PasskeyRPID:     "basaltvault.app",
		CSP: map[string]string{
			"portal":  "default-src 'self'; connect-src wss://relay-staging.basaltvault.app https://console-api-staging.basaltvault.app; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
			"connect": "default-src 'self'; connect-src https://connect-staging.basaltvault.app; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
		},
		VaultURL: "wss://relay-staging.basaltvault.app",
	}
	if got := controlplane.Current(); !reflect.DeepEqual(got, want) {
		t.Fatalf("the staging build's control plane is %+v, want %+v", got, want)
	}
}
