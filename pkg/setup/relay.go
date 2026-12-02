package setup

import (
	"errors"
	"slices"
	"time"

	"github.com/basaltdbhq/basaltdb/internal/core/channel"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
)

// NetworkWebOnly is Description.Network for a code made on a web-only
// network: its agent reaches the database through the database relay.
const NetworkWebOnly = setupcode.NetworkWebOnly

// EngineID is the engine id of the engine key engineKey (SPKI DER, as a
// code's engine key carries it decoded): base64url of the first 16 bytes
// of its SHA-256, 22 characters. A relay grant's sub is this id.
func EngineID(engineKey []byte) string { return channel.EngineIDOf(engineKey) }

// The relay grant's form (CONTRACT.md, Database relay, The grant).
const (
	// RelayGrantType is the grant's JWT typ header.
	RelayGrantType = relaygrant.TokenType
	// RelayGrantAlgorithm is the grant's JWT alg header.
	RelayGrantAlgorithm = relaygrant.Algorithm
	// RelayProtocolPostgres is the protocol claim of a Postgres grant, the
	// only value.
	RelayProtocolPostgres = relaygrant.ProtocolPostgres
	// RelayMinOpenConnections is the least limits.openConnections a grant
	// may carry: the engine keeps one connection in reserve.
	RelayMinOpenConnections = relaygrant.MinOpenConnections
)

// RelayHosts are the relay hosts compiled into the engine, one per region:
// a grant's aud must be one of them. The connect service picks the region.
func RelayHosts() []string { return slices.Clone(relaygrant.RelayHosts) }

// RelayLimits are a grant's limits claim.
type RelayLimits struct {
	OpenConnections int
	DailyBytes      int64
}

// RelayGrant is a relay grant's claims as the engine reads them. Its host
// names the person's database: never log it.
type RelayGrant struct {
	// RelayHost is the aud claim.
	RelayHost string
	// EngineID is the sub claim.
	EngineID string
	// GrantID is the jti claim.
	GrantID string
	// AccountID is the accountId claim.
	AccountID string
	// Agent is the agent claim: the agent whose database access it is.
	Agent     string
	Protocol  string
	Host      string
	Port      int
	IssuedAt  time.Time
	ExpiresAt time.Time
	Limits    RelayLimits
}

// ParseRelayGrant reads token, a compact JWS, as the engine reads a grant,
// without checking its signature: it refuses a header other than
// RelayGrantType and RelayGrantAlgorithm, and anything
// api/connect/relay-grant.schema.json refuses (an unknown or missing claim,
// an aud not in RelayHosts, a host not in lowercase, limits under
// RelayMinOpenConnections). A refusal satisfies RelayGrantInvalid.
func ParseRelayGrant(token string) (RelayGrant, error) { return relayGrant(relaygrant.Parse(token)) }

// RelayGrantInvalid reports whether err is ParseRelayGrant's refusal.
func RelayGrantInvalid(err error) bool { return errors.Is(err, relaygrant.ErrInvalid) }

// relayGrant is g in this package's types.
func relayGrant(g relaygrant.Grant, err error) (RelayGrant, error) {
	return RelayGrant{
		RelayHost: g.RelayHost, EngineID: g.EngineID, GrantID: g.GrantID, AccountID: g.AccountID, Agent: g.Agent,
		Protocol: g.Protocol, Host: g.Host, Port: g.Port, IssuedAt: g.IssuedAt, ExpiresAt: g.ExpiresAt,
		Limits: RelayLimits(g.Limits),
	}, err
}
