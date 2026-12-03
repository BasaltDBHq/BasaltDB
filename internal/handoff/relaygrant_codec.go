package handoff

import (
	"github.com/basaltdbhq/basaltdb/internal/core/controlplane"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant"
)

// The database relay grant's form and relay hosts, forwarded for pkg/setup
// (the connect service signs grants with them).
const (
	RelayGrantType          = relaygrant.TokenType
	RelayGrantAlgorithm     = relaygrant.Algorithm
	RelayProtocolPostgres   = relaygrant.ProtocolPostgres
	RelayMinOpenConnections = relaygrant.MinOpenConnections
)

// RelayHosts returns a copy of the control plane's relay hosts.
func RelayHosts() []string { return controlplane.RelayHosts() }

// ControlPlane is the control plane this engine was built for, forwarded
// for pkg/setup.
type ControlPlane = controlplane.ControlPlane

// CurrentControlPlane returns a copy of the control plane this engine was
// built for.
func CurrentControlPlane() ControlPlane { return controlplane.Current() }
