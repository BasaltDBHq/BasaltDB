package controlplane_test

import (
	"encoding/json"
	"net/url"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/basaltdbhq/basaltdb/internal/core/controlplane"
)

// The checks in this file hold for every profile; each profile's own
// values are in its tagged test file.

func TestCurrentIsACopy(t *testing.T) {
	a := controlplane.Current()
	a.RelayHosts[0] = "changed.example"
	a.CSP[controlplane.PagePortal] = "changed"
	b := controlplane.Current()
	if b.RelayHosts[0] == "changed.example" || b.CSP[controlplane.PagePortal] == "changed" {
		t.Fatal("changing one copy of the control plane changed the next")
	}
	hosts := controlplane.RelayHosts()
	hosts[0] = "changed.example"
	if controlplane.IsRelayHost("changed.example") {
		t.Fatal("changing the relay host list changed the profile")
	}
}

func TestTheValueMatchesTheConstants(t *testing.T) {
	cp := controlplane.Current()
	want := controlplane.ControlPlane{
		Environment:     controlplane.Environment,
		PortalOrigin:    controlplane.PortalOrigin,
		ConnectURL:      controlplane.ConnectURL,
		ConnectAudience: controlplane.ConnectAudience,
		RelayHosts:      controlplane.RelayHosts(),
		PasskeyRPID:     controlplane.PasskeyRPID,
		CSP:             map[string]string{"portal": controlplane.PortalCSP, "connect": controlplane.ConnectPageCSP},
		VaultURL:        controlplane.VaultURL,
	}
	if !reflect.DeepEqual(cp, want) {
		t.Fatalf("Current() = %+v, want %+v", cp, want)
	}
	for _, h := range cp.RelayHosts {
		if !controlplane.IsRelayHost(h) {
			t.Errorf("IsRelayHost(%q) = false", h)
		}
	}
	if controlplane.IsRelayHost("") || controlplane.IsRelayHost("evil.example") {
		t.Error("IsRelayHost accepted a host outside the profile")
	}
}

// The JSON names are the discovery document's, so a profile and a
// document compare field by field.
func TestJSONNamesAreTheDiscoveryDocumentsFields(t *testing.T) {
	raw, err := json.Marshal(controlplane.Current())
	if err != nil {
		t.Fatal(err)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(got))
	for k := range got {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	want := []string{"connectAudience", "connectUrl", "csp", "environment", "passkeyRpId", "portalOrigin", "relayHosts", "vaultUrl"}
	if !slices.Equal(keys, want) {
		t.Fatalf("JSON fields = %v, want %v", keys, want)
	}
}

// Each value has the shape its readers assume: origins with no path,
// the audience the connect URL's host, the portal's host its origin's,
// the passkey relying party the portal's host or a parent of it, and
// each policy naming its own host.
func TestTheProfileIsConsistent(t *testing.T) {
	cp := controlplane.Current()
	portal := origin(t, "portal", cp.PortalOrigin, "https", "http")
	if portal.Host != controlplane.PortalHost {
		t.Errorf("PortalHost %q is not the portal origin's host %q", controlplane.PortalHost, portal.Host)
	}
	connect := origin(t, "connect", cp.ConnectURL, "https", "http")
	if connect.Hostname() != cp.ConnectAudience {
		t.Errorf("connect audience %q is not the connect URL's host %q", cp.ConnectAudience, connect.Hostname())
	}
	origin(t, "vault", cp.VaultURL, "wss", "ws")
	if h := portal.Hostname(); h != cp.PasskeyRPID && !strings.HasSuffix(h, "."+cp.PasskeyRPID) {
		t.Errorf("passkey RP ID %q does not cover the portal host %q", cp.PasskeyRPID, h)
	}
	if len(cp.RelayHosts) == 0 {
		t.Error("no relay host")
	}
	for _, h := range cp.RelayHosts {
		if h == "" || h != strings.ToLower(h) || strings.ContainsAny(h, ":/?#@ ") {
			t.Errorf("relay host %q is not a bare host name", h)
		}
	}
	if !strings.Contains(cp.CSP["portal"], "connect-src "+cp.VaultURL+" "+controlplane.ConsoleAPIURL+";") {
		t.Errorf("portal CSP %q does not name the Vault", cp.CSP["portal"])
	}
	if !strings.Contains(cp.CSP["connect"], "connect-src "+cp.ConnectURL+";") {
		t.Errorf("connect page CSP %q does not name the connect service", cp.CSP["connect"])
	}
}

// origin parses v as an origin with one of the schemes and no path.
func origin(t *testing.T, name, v string, schemes ...string) *url.URL {
	t.Helper()
	u, err := url.Parse(v)
	if err != nil || !slices.Contains(schemes, u.Scheme) || u.Host == "" || v != u.Scheme+"://"+u.Host || v != strings.ToLower(v) {
		t.Fatalf("%s %q is not a %v origin", name, v, schemes)
	}
	return u
}
