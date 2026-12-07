//go:build local && !staging

package controlplane_test

import (
	"reflect"
	"strings"
	"testing"

	"github.com/basaltdbhq/basaltdb/internal/core/controlplane"
)

func TestTheLocalBuildIsLocal(t *testing.T) {
	want := controlplane.ControlPlane{
		Environment:     "local",
		PortalOrigin:    "http://localhost:8788",
		ConnectURL:      "http://localhost:8790",
		ConnectAudience: "localhost",
		RelayHosts:      []string{"localhost"},
		PasskeyRPID:     "localhost",
		CSP: map[string]string{
			"portal":  "default-src 'self'; connect-src ws://localhost:8789 http://localhost:8080; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
			"connect": "default-src 'self'; connect-src http://localhost:8790; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
		},
		VaultURL: "ws://localhost:8789",
	}
	got := controlplane.Current()
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the local build's control plane is %+v, want %+v", got, want)
	}
	if controlplane.DirectGrants() {
		t.Error("the local connect audience is also its relay host: no grant may read as a direct access's")
	}
	for _, v := range []string{got.PortalOrigin, got.ConnectURL, got.VaultURL, got.ConnectAudience, got.PasskeyRPID} {
		if strings.Contains(v, "basaltvault.app") {
			t.Errorf("the local profile names a hosted host: %q", v)
		}
	}
}
