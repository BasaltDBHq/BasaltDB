package handoff

import (
	"slices"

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

// RelayHosts returns a copy of the relay hosts compiled into the engine.
func RelayHosts() []string { return slices.Clone(relaygrant.RelayHosts) }
