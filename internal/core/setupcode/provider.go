package setupcode

// Provider is a database service whose servers are shared: one address
// serves many databases, and a tenant picks one of them (CONTRACT.md,
// Setup, Tenants). Core holds the tenant and asks the provider each
// question about it; it knows no provider itself. internal/app and
// pkg/setup build the providers the engine knows (Providers) and pass
// them in.
type Provider interface {
	// Tenant is the tenant a connection to host as user names, "" when it
	// names none of this provider's.
	Tenant(user, host string) string
	// Allows reports whether a database at host may be named by tenant. The
	// person confirms the tenant's name in place of the host, so a tenant
	// is allowed only on the provider's own hosts.
	Allows(tenant, host string) bool
	// LoginUser is the user role logs in as at host for tenant.
	LoginUser(role, tenant, host string) string
	// Role is the role a login user names at host for tenant: LoginUser's
	// inverse, user itself when it is not of LoginUser's form.
	Role(user, tenant, host string) string
	// Name is where tenant's databases are, as the person reads it, such
	// as "Example project abc".
	Name(tenant string) string
	// SchemaWarning is the summary's warning for table in schema when the
	// schema is the provider's own, "" when it is not.
	SchemaWarning(table, schema string) string
	// NoChannelBinding is the name of host's shared server when it offers
	// no channel binding, such as "the Example pooler"; "" otherwise.
	NoChannelBinding(host string) string
	// UnreachableHint is what the person does when the bot's machine
	// cannot reach a database of tenant at host, as the end of the
	// sentence "To fix it, ...", such as "use the Example pooler string
	// instead"; "" when the provider has no advice for it.
	UnreachableHint(tenant, host string) string
}

// Providers are the providers the engine knows. Every question about a
// tenant goes to the one provider that allows it at the host (For), so two
// providers never answer for each other's tenants. The empty list (nil)
// knows no tenant.
type Providers []Provider

// For is the provider that allows tenant at host, nil when none does or
// tenant is "".
func (ps Providers) For(tenant, host string) Provider {
	if i := ps.index(tenant, host); i >= 0 {
		return ps[i]
	}
	return nil
}

// index is the position of the provider that allows tenant at host, -1
// when none does or tenant is "".
func (ps Providers) index(tenant, host string) int {
	if tenant == "" {
		return -1
	}
	for i, p := range ps {
		if p != nil && p.Allows(tenant, host) {
			return i
		}
	}
	return -1
}

// SameTenant reports whether a and b name one tenant of one provider: the
// same tenant, which the same provider allows at each one's host. A tenant
// no provider allows at its host is never the same as anything, so a
// target cannot borrow another host's tenant.
func (ps Providers) SameTenant(a, b Target) bool {
	i := ps.index(a.Tenant, a.Host)
	return i >= 0 && a.Tenant == b.Tenant && ps.index(b.Tenant, b.Host) == i
}

// Tenant is the tenant a provider reads from user and host and allows
// there, "" when none does or it is not of the contract's shape
// (tenantPattern).
func (ps Providers) Tenant(user, host string) string {
	for _, p := range ps {
		if p == nil {
			continue
		}
		t := p.Tenant(user, host)
		if tenantPattern.MatchString(t) && p.Allows(t, host) {
			return t
		}
	}
	return ""
}

// LoginUser is the user role logs in as at host for tenant: its
// provider's form, role itself when no provider allows tenant there.
func (ps Providers) LoginUser(role, tenant, host string) string {
	if p := ps.For(tenant, host); p != nil {
		return p.LoginUser(role, tenant, host)
	}
	return role
}

// Role is LoginUser's inverse, user itself when no provider allows tenant
// at host.
func (ps Providers) Role(user, tenant, host string) string {
	if p := ps.For(tenant, host); p != nil {
		return p.Role(user, tenant, host)
	}
	return user
}

// TenantName is where tenant's databases at host are, as its provider
// names them to the person; "" when no provider allows tenant there.
func (ps Providers) TenantName(tenant, host string) string {
	if p := ps.For(tenant, host); p != nil {
		return p.Name(tenant)
	}
	return ""
}

// SchemaWarning is the warning of tenant's provider at host for table in
// schema, "" when there is none.
func (ps Providers) SchemaWarning(tenant, host, table, schema string) string {
	if p := ps.For(tenant, host); p != nil {
		return p.SchemaWarning(table, schema)
	}
	return ""
}

// NoChannelBinding is the name of host's shared server when a provider
// says it offers no channel binding, "" otherwise.
func (ps Providers) NoChannelBinding(host string) string {
	for _, p := range ps {
		if p == nil {
			continue
		}
		if n := p.NoChannelBinding(host); n != "" {
			return n
		}
	}
	return ""
}

// UnreachableHint is the hint of tenant's provider at host for a database
// the bot's machine cannot reach, "" when no provider allows tenant there
// or it has none.
func (ps Providers) UnreachableHint(tenant, host string) string {
	if p := ps.For(tenant, host); p != nil {
		return p.UnreachableHint(tenant, host)
	}
	return ""
}

// CheckTenant refuses a code whose target names a tenant no provider of ps
// allows at the target's host (INVALID): the person is shown the tenant in
// place of the host, so a code must not pair a known tenant with a host of
// its own choosing. Decode checks only the tenant's shape; whoever runs a
// code calls this with the providers it knows.
func CheckTenant(p Payload, ps Providers) error {
	if p.Target == nil || p.Target.Tenant == "" || ps.For(p.Target.Tenant, p.Target.Host) != nil {
		return nil
	}
	return invalid("target.tenant is not one a known provider allows at target.host")
}
