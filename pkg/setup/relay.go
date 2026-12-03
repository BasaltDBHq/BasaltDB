package setup

import (
	"github.com/basaltdbhq/basaltdb/internal/core/channel"
	"github.com/basaltdbhq/basaltdb/internal/handoff"
)

// EngineID is the engine id of the engine key engineKey (SPKI DER, as a
// code's engine key carries it decoded): base64url of the first 16 bytes
// of its SHA-256, 22 characters. A relay grant's sub is this id. The caller
// passes a key it has already checked; EngineID checks nothing.
func EngineID(engineKey []byte) string { return channel.EngineIDOf(engineKey) }

// The relay grant's form (CONTRACT.md, Database relay, The grant). The
// connect service signs and verifies grants itself with a standard JWT
// library; these are the names it shares with the engine.
const (
	// RelayGrantType is the grant's JWT typ header.
	RelayGrantType = handoff.RelayGrantType
	// RelayGrantAlgorithm is the grant's JWT alg header.
	RelayGrantAlgorithm = handoff.RelayGrantAlgorithm
	// RelayProtocolPostgres is the protocol claim of a Postgres grant, the
	// only value.
	RelayProtocolPostgres = handoff.RelayProtocolPostgres
	// RelayMinOpenConnections is the least limits.openConnections a grant
	// may carry: the engine keeps one connection in reserve.
	RelayMinOpenConnections = handoff.RelayMinOpenConnections
)

// RelayHosts are the relay hosts compiled into the engine (one per region
// in production, one in staging): a grant's aud must be one of them. The
// connect service picks the relay.
func RelayHosts() []string { return handoff.RelayHosts() }
