package setupcode

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// Address is a collected database address: never a password.
type Address struct {
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Database string `json:"database"`
	// Tenant picks the database when the host is a provider's shared
	// server (Provider), "" otherwise.
	Tenant string `json:"tenant,omitempty"`
}

// The shape limits of a collected address (CONTRACT.md, The engine and a
// connect-only code, Checking the address itself). The host's and port's
// limits (maxHostLen, maxPort) and the tenant's shape (tenantPattern) are
// the same as a setup code's target.
var (
	hostShape     = regexp.MustCompile(`^[A-Za-z0-9.-]{1,253}$`)
	databaseShape = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,63}$`)
)

// ErrAddressInvalid is an address the engine refuses: its shape, or a host
// that resolves to an address outside global unicast (problem
// ADDRESS_INVALID). Its text names nothing of the address, which whoever
// ran the setup chose.
var ErrAddressInvalid = errors.New("the address the connect service handed over was refused")

// Check refuses an address whose host, port, database or tenant is not of
// the contract's shape, or whose tenant no provider of p allows at its
// host, before anything of it is shown or used.
func (a Address) Check(p Providers) error {
	switch {
	case !hostShape.MatchString(a.Host) || len(a.Host) > maxHostLen || strings.HasPrefix(a.Host, "-") || strings.Contains(a.Host, ".."),
		a.Port < 1 || a.Port > maxPort,
		!databaseShape.MatchString(a.Database),
		a.Tenant != "" && !tenantPattern.MatchString(a.Tenant):
		return ErrAddressInvalid
	}
	if err := a.checkTenant(p); err != nil {
		return err
	}
	return a.checkAsDatabaseURL(p)
}

// checkAsDatabaseURL applies the rules of basalt init --remote's
// --database-url (step 1) to the connection string the agent would log in
// with at a: the database that string names, as init reads it, must be
// exactly a, tenant included. So the engine accepts no address that would
// read as another database.
func (a Address) checkAsDatabaseURL(p Providers) error {
	u := &url.URL{
		Scheme: "postgres", User: url.User(LoginUser(p, a, "basalt")),
		Host: net.JoinHostPort(a.Host, strconv.Itoa(a.Port)), Path: "/" + a.Database,
	}
	t, err := TargetOf(u, p)
	if err != nil || t.Host != a.Host || t.Port != a.Port || t.Database != a.Database || t.Tenant != a.Tenant {
		return ErrAddressInvalid
	}
	return nil
}

// Canonical is a as a reach report names it: the host and the tenant in
// lowercase (CONTRACT.md, Connect, The reach check). The port and the
// database are as given.
func (a Address) Canonical() Address {
	a.Host, a.Tenant = strings.ToLower(a.Host), strings.ToLower(a.Tenant)
	return a
}

// Key names a's canonical form without holding it: the probe cache keeps
// this, never the address.
func (a Address) Key() string {
	c := a.Canonical()
	sum := sha256.Sum256([]byte(c.Host + "\n" + strconv.Itoa(c.Port) + "\n" + c.Database + "\n" + c.Tenant))
	return hex.EncodeToString(sum[:])
}

// Endpoint is the server a login lands on: the host and port, plus the name
// that picks the database when one address serves many (lowercase). Not the
// resolved address, the database, the user's role or the pin: none of them
// changes which server a login reaches, so a caller that remembers a result
// per server shares one entry across agents.
func (a Address) Endpoint() string {
	return strings.ToLower(a.Host) + ":" + strconv.Itoa(a.Port) + "|" + strings.ToLower(a.Tenant)
}

// checkTenant ties a tenant to the host, since Name shows the tenant in
// place of the host and the person confirms what Name says: a provider of
// p must allow the tenant there.
func (a Address) checkTenant(p Providers) error {
	if a.Tenant == "" || p.For(a.Tenant, a.Host) != nil {
		return nil
	}
	return ErrAddressInvalid
}

// Name is the database as the agent names it to the person: "<the
// provider's name for the tenant>, database <db>" or "<host>:<port>,
// database <db>".
func (a Address) Name(p Providers) string {
	if n := p.TenantName(a.Tenant, a.Host); n != "" {
		return n + ", database " + a.Database
	}
	return net.JoinHostPort(a.Host, strconv.Itoa(a.Port)) + ", database " + a.Database
}

// LoginUser is the user the agent's role logs in as at a: the provider's
// form when a's tenant is one of p's, the role otherwise.
func LoginUser(p Providers, a Address, role string) string {
	return p.LoginUser(role, a.Tenant, a.Host)
}
