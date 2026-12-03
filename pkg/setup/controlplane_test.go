package setup_test

import (
	"slices"
	"testing"

	"github.com/basaltdbhq/basaltdb/pkg/setup"
)

// The control plane another program reads is the one the engine module
// signs, verifies and dials with.
func TestCurrentControlPlaneIsWhatTheEngineUses(t *testing.T) {
	cp := setup.CurrentControlPlane()
	if cp.ConnectAudience != setup.ConnectAudience {
		t.Errorf("connect audience %q, the engine signs with %q", cp.ConnectAudience, setup.ConnectAudience)
	}
	if cp.PasskeyRPID != setup.PortalRPID {
		t.Errorf("passkey relying party %q, the engine verifies %q", cp.PasskeyRPID, setup.PortalRPID)
	}
	if !slices.Equal(cp.RelayHosts, setup.RelayHosts()) {
		t.Errorf("relay hosts %v, the engine dials %v", cp.RelayHosts, setup.RelayHosts())
	}
}
