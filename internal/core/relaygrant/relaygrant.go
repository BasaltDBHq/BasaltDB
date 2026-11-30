// Package relaygrant reads a database relay grant (CONTRACT.md, Database
// relay, The grant): the token the connect service signs so the relay
// carries one engine's connections to one database. The engine does not
// check the connect service's signature; it reads the payload only to
// compare it with the address it collected and to know the grant's relay
// host, expiry and limits.
package relaygrant

import (
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/basaltdbhq/basaltdb/internal/lib/strictjson"
)

// Prefix starts every grant token: basalt-db-relay-grant.1.<payload>.<sig>.
const Prefix = "basalt-db-relay-grant.1."

// format is the only payload format.
const format = 1

// sigBytes is the connect service's signature: 64 bytes r || s.
const sigBytes = 64

// sigChars is the signature in base64url.
const sigChars = 86

// RelayHosts are the relay hosts compiled into the engine, one per region.
// The engine dials a grant's relayHost only when it is one of them.
var RelayHosts = []string{"db-relay-us.basaltvault.app", "db-relay-eu.basaltvault.app", "db-relay-sea.basaltvault.app"}

// The ports a relay carries.
const (
	portDirect = 5432
	portPooler = 6543
)

var (
	engineIDPattern  = regexp.MustCompile(`^[A-Za-z0-9_-]{22}$`)
	hostPattern      = regexp.MustCompile(`^[a-z0-9.-]{1,253}$`)
	accountIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
)

// ErrInvalid is a token that is not a grant in the contract's form.
var ErrInvalid = errors.New("the database relay grant is not valid")

// Limits are the grant's limits, enforced by the relay.
type Limits struct {
	OpenConnections int   `json:"openConnections"`
	DailyBytes      int64 `json:"dailyBytes"`
}

// payload is the grant's JSON, closed: relay-grant.schema.json.
type payload struct {
	Format    int     `json:"format"`
	RelayHost string  `json:"relayHost"`
	AccountID string  `json:"accountId"`
	EngineID  string  `json:"engineId"`
	Host      string  `json:"host"`
	Port      int     `json:"port"`
	IssuedAt  string  `json:"issuedAt"`
	ExpiresAt string  `json:"expiresAt"`
	GrantID   string  `json:"grantId"`
	Limits    *Limits `json:"limits"`
}

// Grant is a parsed grant. Its host names the person's database: never
// log it.
type Grant struct {
	RelayHost string
	EngineID  string
	Host      string
	Port      int
	IssuedAt  time.Time
	ExpiresAt time.Time
	GrantID   string
	Limits    Limits
}

// Parse reads token, refusing anything relay-grant.schema.json refuses: an
// unknown or missing field, a relay host not compiled in, a port other
// than 5432 or 6543, a host not in lowercase.
func Parse(token string) (Grant, error) {
	rest, ok := strings.CutPrefix(token, Prefix)
	if !ok {
		return Grant{}, ErrInvalid
	}
	enc, sig, ok := strings.Cut(rest, ".")
	if !ok || enc == "" || len(sig) != sigChars {
		return Grant{}, ErrInvalid
	}
	if raw, err := base64.RawURLEncoding.Strict().DecodeString(sig); err != nil || len(raw) != sigBytes {
		return Grant{}, ErrInvalid
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(enc)
	if err != nil {
		return Grant{}, ErrInvalid
	}
	var p payload
	if err := strictjson.Decode(raw, &p); err != nil {
		return Grant{}, ErrInvalid
	}
	g, err := p.grant()
	if err != nil {
		return Grant{}, fmt.Errorf("%w: %s", ErrInvalid, err.Error())
	}
	return g, nil
}

func (p payload) grant() (Grant, error) {
	switch {
	case p.Format != format:
		return Grant{}, errors.New("format is not 1")
	case !slices.Contains(RelayHosts, p.RelayHost):
		return Grant{}, errors.New("relayHost is not a relay this engine knows")
	case !accountIDPattern.MatchString(p.AccountID):
		return Grant{}, errors.New("accountId is missing or malformed")
	case !engineIDPattern.MatchString(p.EngineID):
		return Grant{}, errors.New("engineId is malformed")
	case !hostPattern.MatchString(p.Host):
		return Grant{}, errors.New("host is missing or not lowercase")
	case p.Port != portDirect && p.Port != portPooler:
		return Grant{}, errors.New("port is not 5432 or 6543")
	case p.Limits == nil || p.Limits.OpenConnections < 1 || p.Limits.DailyBytes < 1:
		return Grant{}, errors.New("limits are missing")
	}
	if _, err := uuid.Parse(p.GrantID); err != nil || len(p.GrantID) != len(uuid.Nil.String()) {
		return Grant{}, errors.New("grantId is not a UUID")
	}
	issued, err := time.Parse(time.RFC3339, p.IssuedAt)
	if err != nil {
		return Grant{}, errors.New("issuedAt is not an RFC 3339 time")
	}
	expires, err := time.Parse(time.RFC3339, p.ExpiresAt)
	if err != nil {
		return Grant{}, errors.New("expiresAt is not an RFC 3339 time")
	}
	return Grant{
		RelayHost: p.RelayHost, EngineID: p.EngineID, Host: p.Host, Port: p.Port,
		IssuedAt: issued, ExpiresAt: expires, GrantID: p.GrantID, Limits: *p.Limits,
	}, nil
}

// Matches reports whether the grant is for host and port, the host in
// canonical form (lowercase, no trailing dot).
func (g Grant) Matches(host string, port int) bool {
	return g.Host == strings.TrimSuffix(strings.ToLower(host), ".") && g.Port == port
}
