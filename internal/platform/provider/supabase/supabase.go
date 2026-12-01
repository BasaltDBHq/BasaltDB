// Package supabase is the Supabase provider of the setup code's tenant
// (setupcode.Provider): a project's ref is the tenant, read from its own
// host db.<ref>.supabase.co or from the login user <role>.<ref> on
// Supabase's pooler (Supavisor), which routes a login by it. It also knows
// the host names of both, for the adapters that choose a connection's
// channel binding.
package supabase

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
)

// Provider is Supabase as a setupcode.Provider. Its zero value is ready.
type Provider struct{}

var _ setupcode.Provider = Provider{}

// refPattern is the shape of a project ref: twenty lowercase letters and
// digits.
var refPattern = regexp.MustCompile(`^[a-z0-9]{20}$`)

// directStart and directSuffix frame a project's own host,
// db.<ref>.supabase.co.
const (
	directStart  = "db."
	directSuffix = ".supabase.co"
)

// poolerSuffixes are the host suffixes of Supabase's pooler (Supavisor):
// its certificate names both *.pooler.supabase.com and
// *.pooler.supabase.co.
var poolerSuffixes = []string{".pooler.supabase.com", ".pooler.supabase.co"}

// ownSchemas are Supabase's own schemas: a table there is flagged more
// strongly when the target is a Supabase project.
var ownSchemas = map[string]bool{"auth": true, "storage": true}

// normal is host as the host checks compare it: lowercase, without a
// trailing dot.
func normal(host string) string { return strings.TrimSuffix(strings.ToLower(host), ".") }

// PoolerHost reports whether host is one of Supabase's pooler hosts, which
// route a connection by the project ref after the role name (user
// "postgres.<ref>" logs in as role postgres of project <ref>) and offer no
// channel binding. The match is on a label boundary, in any case, with or
// without a trailing dot: aws-0-x.pooler.supabase.co is one,
// evilpooler.supabase.com and pooler.supabase.com are not.
func PoolerHost(host string) bool {
	host = normal(host)
	for _, s := range poolerSuffixes {
		if strings.HasSuffix(host, s) {
			return true
		}
	}
	return false
}

// DirectHost reports whether host is a Supabase project's own database
// host, db.<ref>.supabase.co, in any case, with or without a trailing dot.
// It offers channel binding (SCRAM-SHA-256-PLUS); the pooler does not.
func DirectHost(host string) bool {
	return directRef(normal(host)) != ""
}

// directRef is the ref of a project's own host, "" for any other host.
// host is in lowercase.
func directRef(host string) string {
	if !strings.HasPrefix(host, directStart) || !strings.HasSuffix(host, directSuffix) {
		return ""
	}
	ref := strings.TrimSuffix(strings.TrimPrefix(host, directStart), directSuffix)
	if !refPattern.MatchString(ref) {
		return ""
	}
	return ref
}

// Tenant is the project ref the host names (a project's own host) or the
// user names after its first dot (the pooler), "" otherwise.
func (Provider) Tenant(user, host string) string {
	ref := directRef(strings.ToLower(host))
	if PoolerHost(host) {
		_, ref, _ = strings.Cut(user, ".")
	}
	if !refPattern.MatchString(ref) {
		return ""
	}
	return ref
}

// Allows reports whether tenant is a project ref named with host: the
// project's own host, or the pooler.
func (Provider) Allows(tenant, host string) bool {
	if !refPattern.MatchString(tenant) {
		return false
	}
	return PoolerHost(host) || strings.EqualFold(host, directStart+tenant+directSuffix)
}

// LoginUser is <role>.<ref> through the pooler, the role on the project's
// own host.
func (Provider) LoginUser(role, tenant, host string) string {
	if PoolerHost(host) {
		return role + "." + tenant
	}
	return role
}

// Role is user without its .<ref> through the pooler.
func (Provider) Role(user, tenant, host string) string {
	if PoolerHost(host) {
		return strings.TrimSuffix(user, "."+tenant)
	}
	return user
}

// Name is "Supabase project <ref>".
func (Provider) Name(tenant string) string { return "Supabase project " + tenant }

// SchemaWarning flags a table in Supabase's auth or storage schema.
func (Provider) SchemaWarning(table, schema string) string {
	if !ownSchemas[schema] {
		return ""
	}
	return fmt.Sprintf("Warning: %s is in Supabase's own %s schema. An agent there can reach your users' accounts or files: run this only if you are sure.", table, schema)
}

// NoChannelBinding names the pooler, which offers no channel binding.
func (Provider) UnreachableHint(string, string) string {
	return "open the same link again and paste your Supabase project's pooler connection string (Connect, Session pooler) instead"
}

func (Provider) NoChannelBinding(host string) string {
	if PoolerHost(host) {
		return "the Supabase pooler"
	}
	return ""
}
