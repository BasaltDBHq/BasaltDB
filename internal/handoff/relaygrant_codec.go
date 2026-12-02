package handoff

import (
	"errors"
	"slices"

	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant"
)

// The database relay grant codec and relay hosts, forwarded for pkg/setup
// (the connect service signs and renews grants with them).
const (
	RelayGrantType          = relaygrant.TokenType
	RelayGrantAlgorithm     = relaygrant.Algorithm
	RelayProtocolPostgres   = relaygrant.ProtocolPostgres
	RelayMinOpenConnections = relaygrant.MinOpenConnections
)

// RelayGrant is a parsed database relay grant.
type RelayGrant = relaygrant.Grant

// RelayHosts returns a copy of the relay hosts compiled into the engine.
func RelayHosts() []string { return slices.Clone(relaygrant.RelayHosts) }

// ParseRelayGrant reads a grant without checking its signature.
func ParseRelayGrant(token string) (RelayGrant, error) { return relaygrant.Parse(token) }

// RelayGrantInvalid reports whether err says a token is not a grant.
func RelayGrantInvalid(err error) bool { return errors.Is(err, relaygrant.ErrInvalid) }
