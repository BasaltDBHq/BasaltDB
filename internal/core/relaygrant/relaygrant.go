// Package relaygrant reads a database relay grant (CONTRACT.md, Database
// relay, The grant): the JWT the connect service signs (ES256) so the relay
// carries one database access's connections: one agent of one engine on
// one database, named by the grant's access id. The engine does not
// check the connect service's signature; it reads the claims only to
// compare them with the address it collected and to know the grant's
// relay, protocol, expiry and limits. Nothing here is specific to one
// store: the protocol names the store's wire protocol, and the store's
// adapter checks the rest.
package relaygrant

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"

	"github.com/basaltdbhq/basaltdb/internal/core/guardmodel"
	"github.com/basaltdbhq/basaltdb/internal/lib/strictjson"
)

// The grant's JWS header.
const (
	// TokenType is the header's typ: the grant's domain and version.
	TokenType = "basalt-db-relay-grant.v1+jwt" //nolint:gosec // a JWT type name, not a credential
	// Algorithm is the header's alg, the only one a grant is signed with.
	Algorithm = "ES256"
)

// ProtocolPostgres is the protocol claim of a grant for a Postgres
// connection.
const ProtocolPostgres = "POSTGRES"

// protocols are the protocol claim's values.
var protocols = []string{ProtocolPostgres}

// sigBytes is an ES256 signature: 64 bytes r || s.
const sigBytes = 64

// maxPort is the highest TCP port.
const maxPort = 65535

// RelayHosts are the relay hosts compiled into the engine, one per region.
// The engine dials a grant's audience only when it is one of them.
var RelayHosts = []string{"db-relay-us.basaltvault.app", "db-relay-eu.basaltvault.app", "db-relay-sea.basaltvault.app"}

var (
	engineIDPattern  = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
	hostPattern      = regexp.MustCompile(`^[a-z0-9.-]{1,253}$`)
	accountIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	accessIDPattern  = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
)

// ErrInvalid is a token that is not a grant in the contract's form.
var ErrInvalid = errors.New("the database relay grant is not valid")

// MinOpenConnections is the fewest open connections a grant allows: the
// engine keeps one for its own single connections and gives the pool the rest.
const MinOpenConnections = 2

// Limits are the grant's limits, enforced by the relay.
type Limits struct {
	OpenConnections int   `json:"openConnections"`
	DailyBytes      int64 `json:"dailyBytes"`
}

// claims are the grant's claims, closed: relay-grant.schema.json.
type claims struct {
	Aud       string  `json:"aud"`
	Sub       string  `json:"sub"`
	Jti       string  `json:"jti"`
	Iat       *int64  `json:"iat"`
	Exp       *int64  `json:"exp"`
	AccountID string  `json:"accountId"`
	AccessID  string  `json:"accessId"`
	Agent     string  `json:"agent"`
	Protocol  string  `json:"protocol"`
	Host      string  `json:"host"`
	Port      int     `json:"port"`
	Limits    *Limits `json:"limits"`
}

// Grant is a parsed grant. Its host names the person's database: never
// log it.
type Grant struct {
	// RelayHost is the aud claim: the relay the engine dials.
	RelayHost string
	// EngineID is the sub claim.
	EngineID string
	// GrantID is the jti claim.
	GrantID string
	// AccessID is the accessId claim (opaque): the database access the
	// grant is for, one agent on one database. The relay keys revokes,
	// open connections and usage by it, and a renewal keeps it.
	AccessID string
	// Agent is the agent claim: the agent whose database access the grant is
	// for.
	Agent     string
	Protocol  string
	Host      string
	Port      int
	IssuedAt  time.Time
	ExpiresAt time.Time
	Limits    Limits
}

// Parse reads token, a compact JWS, without checking its signature, and
// refuses a header other than typ basalt-db-relay-grant.v1+jwt and alg
// ES256 (any kid is read past: it names the connect service's key for the
// relay), and anything relay-grant.schema.json refuses: an unknown or
// missing claim, an audience not compiled in, a host not in lowercase.
func Parse(token string) (Grant, error) {
	p := jwt.NewParser(jwt.WithValidMethods([]string{Algorithm}), jwt.WithStrictDecoding())
	t, parts, err := p.ParseUnverified(token, jwt.MapClaims{})
	if err != nil {
		return Grant{}, ErrInvalid
	}
	if typ, _ := t.Header["typ"].(string); typ != TokenType || t.Method == nil || t.Method.Alg() != Algorithm {
		return Grant{}, ErrInvalid
	}
	if len(t.Signature) != sigBytes {
		return Grant{}, ErrInvalid
	}
	raw, err := p.DecodeSegment(parts[1])
	if err != nil {
		return Grant{}, ErrInvalid
	}
	var c claims
	if err := strictjson.Decode(raw, &c); err != nil {
		return Grant{}, ErrInvalid
	}
	g, err := c.grant()
	if err != nil {
		return Grant{}, fmt.Errorf("%w: %s", ErrInvalid, err.Error())
	}
	return g, nil
}

func (c claims) grant() (Grant, error) {
	switch {
	case !slices.Contains(RelayHosts, c.Aud):
		return Grant{}, errors.New("aud is not a relay this engine knows")
	case !engineIDPattern.MatchString(c.Sub):
		return Grant{}, errors.New("sub is not an engine id")
	case !accountIDPattern.MatchString(c.AccountID):
		return Grant{}, errors.New("accountId is missing or malformed")
	case !accessIDPattern.MatchString(c.AccessID):
		return Grant{}, errors.New("accessId is missing or malformed")
	case !guardmodel.ValidAgentName(c.Agent):
		return Grant{}, errors.New("agent is missing or not an agent name")
	case !slices.Contains(protocols, c.Protocol):
		return Grant{}, errors.New("protocol is not one the contract names")
	case !hostPattern.MatchString(c.Host):
		return Grant{}, errors.New("host is missing or not lowercase")
	case c.Port < 1 || c.Port > maxPort:
		return Grant{}, errors.New("port is not a TCP port")
	case c.Iat == nil || c.Exp == nil:
		return Grant{}, errors.New("iat or exp is missing")
	case c.Limits == nil || c.Limits.OpenConnections < MinOpenConnections || c.Limits.DailyBytes < 1:
		return Grant{}, errors.New("limits are missing")
	}
	if _, err := uuid.Parse(c.Jti); err != nil || len(c.Jti) != len(uuid.Nil.String()) {
		return Grant{}, errors.New("jti is not a UUID")
	}
	return Grant{
		RelayHost: c.Aud, EngineID: c.Sub, GrantID: c.Jti, AccessID: c.AccessID, Agent: c.Agent, Protocol: c.Protocol, Host: c.Host, Port: c.Port,
		IssuedAt: time.Unix(*c.Iat, 0).UTC(), ExpiresAt: time.Unix(*c.Exp, 0).UTC(), Limits: *c.Limits,
	}, nil
}

// Matches reports whether the grant is for host and port, the host in
// canonical form (lowercase, no trailing dot).
func (g Grant) Matches(host string, port int) bool {
	return g.Host == strings.TrimSuffix(strings.ToLower(host), ".") && g.Port == port
}

// Renews reports whether g may replace old at renewal: the same access id,
// engine, agent, host and port. A renewal never moves a grant to another
// access.
func (g Grant) Renews(old Grant) bool {
	return g.AccessID == old.AccessID && g.EngineID == old.EngineID && g.Agent == old.Agent && g.Matches(old.Host, old.Port)
}
