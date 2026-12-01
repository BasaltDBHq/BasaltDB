package setup

import (
	"fmt"
	"strings"

	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
)

// ConnConfig is where an open admin connection points: its host, port,
// database and user, and every host it falls back to.
type ConnConfig struct {
	Host      string
	Port      uint16
	Database  string
	User      string
	Fallbacks []ConnHost
}

// ConnHost is one host and port a connection may use.
type ConnHost struct {
	Host string
	Port uint16
}

// CheckTarget refuses an admin connection whose database, got, is not the
// code's target (step 3, CO-17): with a tenant, the same tenant of the
// same provider, allowed at both hosts, and the same database; otherwise
// the same host, port and database. prov reads and names a tenant
// (setupcode.Providers).
func CheckTarget(p setupcode.Payload, got setupcode.Target, prov setupcode.Providers) error {
	if p.Target == nil || SameDatabase(*p.Target, got, prov) {
		// A connect-only code has no target: the database the connection
		// names is the setup's (never TARGET_MISMATCH).
		return nil
	}
	want := TargetWords(*p.Target, prov)
	msg := fmt.Sprintf("This setup code is for database %s of %s (the agent connects there). Your admin connection string points at database %s of %s. "+
		"Paste the admin connection string of %s on the page instead, or ask %s for a new code for the database you meant",
		p.Target.Database, want, got.Database, TargetWords(got, prov), want, AgentWord(p))
	return setuprunRefuse(SetuprunCodeTargetMismatch, msg+".")
}

// CheckConnTarget is CheckTarget for an open connection's configuration:
// its host, port, database and user, and every fallback on the same host
// and port (the driver adds one per TLS mode it tries). Its message names
// no connection string.
func CheckConnTarget(p setupcode.Payload, cfg ConnConfig, prov setupcode.Providers) error {
	for _, fb := range cfg.Fallbacks {
		if !strings.EqualFold(fb.Host, cfg.Host) || fb.Port != cfg.Port {
			return setuprunRefuse(SetuprunCodeTargetMismatch, "the admin connection names several hosts; connect to the database's one host")
		}
	}
	return CheckTarget(p, setupcode.ConnTarget(prov, cfg.Host, int(cfg.Port), cfg.Database, cfg.User), prov)
}

// SameDatabase compares by database identity (CO-17): a tenant by itself,
// its provider and the database name, so a provider's shared and own hosts
// match; anything else by host, port and database. A tenant no provider
// of prov allows at its host matches nothing (setupcode.Providers.SameTenant).
func SameDatabase(want, got setupcode.Target, prov setupcode.Providers) bool {
	if want.Tenant != "" {
		return prov.SameTenant(want, got) && got.Database == want.Database
	}
	return strings.EqualFold(got.Host, want.Host) && got.Port == want.Port && got.Database == want.Database
}

// TargetWords names where a target is: its provider's name for its tenant
// (setupcode.Providers.TenantName), or host:port.
func TargetWords(t setupcode.Target, prov setupcode.Providers) string {
	if n := prov.TenantName(t.Tenant, t.Host); n != "" {
		return n
	}
	return fmt.Sprintf("%s:%d", printableLabel(t.Host), t.Port)
}
