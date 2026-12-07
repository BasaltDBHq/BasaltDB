// Package pgdial opens every Basalt connection to Postgres: the engine's
// agent pools and the CLI's connections (init, uninstall, log, approve,
// revert). They work through a transaction-mode pooler (Supavisor on port
// 6543, PgBouncer) without the person changing the connection string.
//
// pgx's default caches named prepared statements per client connection. A
// transaction pooler hands each transaction a different server connection,
// so a cached name is missing there ("does not exist") or another client
// already prepared it ("already exists", 42P05). QueryExecModeExec sends
// Parse, Bind and Execute of an unnamed statement in one round trip, which
// no pooler can split. Parameters are sent in text form with the types
// their Go values imply. A connection string that sets
// default_query_exec_mode keeps its own mode.
//
// Every connection with sslmode=verify-full also trusts the roots of the
// trust profile that matches its host (package trustprofile): the built-in
// profiles (Supabase, Amazon RDS) and the operator's own in trust.d, which
// the process names with SetTrust. So the agent's credential, the hand-off
// probe and init's probes verify those hosts' certificates without an
// sslrootcert. A single connection reads the profiles when its config is
// parsed; a pool reads them again for each new connection, so a profile the
// operator adds applies from the next connection on, with no restart.
package pgdial

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/basaltdbhq/basaltdb/internal/platform/postgres/pgquerier"
	"github.com/basaltdbhq/basaltdb/pkg/trustprofile"
)

// trustSource gives the trust profiles a new connection uses; nil is the
// built-in profiles alone.
var trustSource atomic.Pointer[func() *trustprofile.Set]

// SetTrust makes every connection opened from now on use the profiles src
// returns, read for each connection (the engine and the CLI pass the
// operator's trust.d with the built-in profiles). nil restores the
// built-in profiles alone.
func SetTrust(src func() *trustprofile.Set) {
	if src == nil {
		trustSource.Store(nil)
		return
	}
	trustSource.Store(&src)
}

// Trust is the trust profiles a connection opened now uses.
func Trust() *trustprofile.Set {
	if src := trustSource.Load(); src != nil {
		return (*src)()
	}
	return trustprofile.BuiltInSet()
}

// execModeKey is pgx's connection string setting for the query mode.
const execModeKey = "default_query_exec_mode"

// DefaultMode is the query mode of every Basalt connection unless the
// connection string sets one.
const DefaultMode = pgx.QueryExecModeExec

// ConnConfig parses dsn, applies DefaultMode and trusts the roots of the
// profile that matches each host (Trust).
func ConnConfig(dsn string) (*pgx.ConnConfig, error) {
	return connConfigTrusting(dsn, nil)
}

// connConfigTrusting is ConnConfig with set's profiles in place of Trust's;
// nil is Trust's. Tests give test CAs to stand in for a provider's roots.
func connConfigTrusting(dsn string, set *trustprofile.Set) (*pgx.ConnConfig, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	apply(dsn, cfg)
	if set == nil {
		set = Trust()
	}
	trustConfig(&cfg.Config, set)
	return cfg, nil
}

// ConnConfigPinned is ConnConfig for a login that trusts one pinned
// certificate authority for its host and nothing else: p's roots are the
// only roots (the system's authorities do not count), whatever roots the
// string or the environment names (sslrootcert, PGSSLROOTCERT). dsn must be
// sslmode=verify-full, as the setup page builds it; the pin is then checked
// as the setup page makes it (the host name too, or the chain alone for a
// profile with verify: ca).
func ConnConfigPinned(dsn string, p *trustprofile.Profile) (*pgx.ConnConfig, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	apply(dsn, cfg)
	tlsConfigs := []*tls.Config{cfg.TLSConfig}
	for _, fb := range cfg.Fallbacks {
		tlsConfigs = append(tlsConfigs, fb.TLSConfig)
	}
	for _, t := range tlsConfigs {
		if t == nil || t.InsecureSkipVerify {
			return nil, errors.New("pgdial: a pinned login needs sslmode=verify-full")
		}
		t.RootCAs = nil // a root the string or the environment named is not the pin
	}
	trustConfig(&cfg.Config, trustprofile.NewSet(nil, []*trustprofile.Profile{p}, nil))
	if !p.VerifiesCA() {
		for _, t := range tlsConfigs {
			t.RootCAs = p.OwnPool()
		}
	}
	return cfg, nil
}

// Connect opens one connection to dsn with DefaultMode.
func Connect(ctx context.Context, dsn string) (*pgx.Conn, error) {
	cfg, err := ConnConfig(dsn)
	if err != nil {
		return nil, err
	}
	return pgx.ConnectConfig(ctx, cfg)
}

// PingTimeout bounds the check a pool makes on a connection that sat idle
// before handing it out. pgx pings a pooled connection idle for at least a
// second and discards it when the ping fails, but waits for that ping with
// no limit of its own. A connection that died while the machine slept or
// was paused (a laptop, a bot's computer) can leave that ping waiting until
// TCP gives up, which takes minutes; with the bound the pool discards it
// and opens a fresh one.
const PingTimeout = 5 * time.Second

// PoolConfig parses dsn for a pool and applies DefaultMode and PingTimeout. Its
// BeforeConnect trusts, on each new connection's copy of the config, the
// roots of the profile that matches each host as Trust gives them then. A
// caller that sets its own BeforeConnect calls the one it replaces first.
//
// relay is one agent's database relay on the engine: a new connection to
// the host and port its grant names goes through the relay, on its
// stricter rules, or fails. nil relay (the CLI, tests) is always direct.
func PoolConfig(dsn string, relay RelaySource) (*pgxpool.Config, error) {
	return poolConfig(dsn, Trust, relay)
}

// poolConfig is PoolConfig with the trust profiles and the database relay
// read from trust and relay on each new connection. A connection to the
// host and port the relay's grant names goes through the relay, on its
// stricter rules, or fails; every other connection is direct.
func poolConfig(dsn string, trust func() *trustprofile.Set, relay RelaySource) (*pgxpool.Config, error) {
	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	apply(dsn, cfg.ConnConfig)
	cfg.PingTimeout = PingTimeout
	cfg.BeforeConnect = func(ctx context.Context, cc *pgx.ConnConfig) error {
		rl, err := route(ctx, &cc.Config, trust(), relay)
		if err == nil && rl != nil && rl.Logins != nil {
			// The pool's logins through the relay: one at a time, and
			// never again with a credential the database refused
			// (CONTRACT.md, Database relay, Probing and the first login).
			rl.Logins.install(&cc.Config, true)
		}
		return err
	}
	return cfg, nil
}

// route makes cfg, a new connection's config, go through the relay that
// relay gives (one agent's) when its grant names cfg's host and port, on the relay's stricter
// rules or not at all; any other connection is direct and trusts set's
// profiles.
func route(ctx context.Context, cfg *pgconn.Config, set *trustprofile.Set, relay RelaySource) (*Relay, error) {
	if relay == nil {
		trustConfig(cfg, set)
		return nil, nil //nolint:nilnil // a nil Relay is a direct connection
	}
	if r := relay(ctx); r != nil {
		p, err := r.parsed()
		if err != nil {
			return nil, err
		}
		direct := p.grant.Direct || p.Direct
		switch {
		case direct && p.Refused != nil && p.grant.Matches(cfg.Host, int(cfg.Port)):
			// The access was refused because it ended: the agent's
			// connection fails here, before any login reaches the
			// database (CONTRACT.md, Accounts on the connect service, A
			// grant for a direct access).
			return nil, p.Refused
		case direct:
			// No relay accepts a direct grant, and a relay grant on the
			// direct path is not used: the connection is direct.
		case p.grant.Matches(cfg.Host, int(cfg.Port)):
			err = p.relayConfig(cfg, set)
			return p, err
		}
	}
	trustConfig(cfg, set)
	return nil, nil //nolint:nilnil // a nil Relay is a direct connection
}

// ConnectEngine is Connect for a connection the engine opens on an
// agent's own credential outside its pool: it goes through the database
// relay with that agent's relay, as the agent's pool does (PoolConfig);
// nil relay is Connect. Never use it for a probe with a wrong password:
// through the relay, a host may ban the address the relay uses.
// Through the relay its login waits its turn at the agent's LoginGate and
// a refusal is recorded there, as the pool's are.
func ConnectEngine(ctx context.Context, dsn string, relay RelaySource) (*pgx.Conn, error) {
	return connectEngine(ctx, dsn, Trust(), relay, true)
}

// ConnectPending is ConnectEngine for a credential the database is
// expected to refuse until the person acts (a .pending credential, before
// its code ran): through the relay its login waits its turn and is refused
// at once for a credential the gate holds refused, but its own refusal is
// not recorded. The caller limits how often it tries.
func ConnectPending(ctx context.Context, dsn string, relay RelaySource) (*pgx.Conn, error) {
	return connectEngine(ctx, dsn, Trust(), relay, false)
}

// connectEngine is ConnectEngine with set's profiles and relay's relay;
// record says whether the gate records the login's refusal.
func connectEngine(ctx context.Context, dsn string, set *trustprofile.Set, relay RelaySource, record bool) (*pgx.Conn, error) {
	cfg, err := engineConfig(ctx, dsn, set, relay, record)
	if err != nil {
		return nil, err
	}
	return pgx.ConnectConfig(ctx, cfg)
}

// engineConfig is connectEngine's config, before it connects.
func engineConfig(ctx context.Context, dsn string, set *trustprofile.Set, relay RelaySource, record bool) (*pgx.ConnConfig, error) {
	cfg, err := pgx.ParseConfig(dsn)
	if err != nil {
		return nil, err
	}
	apply(dsn, cfg)
	rl, err := route(ctx, &cfg.Config, set, relay)
	if err != nil {
		return nil, err
	}
	if rl != nil && rl.Logins != nil {
		rl.Logins.install(&cfg.Config, record)
	}
	if rl != nil && rl.Reserve != nil {
		// oneDial outermost: the CancelRequest pgx dials when a broken
		// connection closes fails at once, never waiting for the slot the
		// dying connection itself still holds.
		cfg.DialFunc = oneDial(rl.Reserve.wrap(cfg.DialFunc))
	}
	return cfg, nil
}

// TrustOfConfig is what verifies the certificate of cfg's first host, a
// config as parsed (a pool's own, before BeforeConnect): the profile Trust
// gives now, the connection's own sslrootcert, the system's authorities,
// or nothing (sslmode below verify-full); and the operator files Trust
// refused.
func TrustOfConfig(cfg *pgconn.Config) (trustprofile.Applied, []trustprofile.Refused) {
	set := Trust()
	return explainConfig(cfg, set), set.Refused()
}

// Pinned is a database host a trust profile pins: its name as pinned, its
// port, and the certificates it is pinned to. An unnamed struct, so the
// CLI declares the same type with no import of this package.
type Pinned = struct {
	Host  string
	Port  int
	Roots []*x509.Certificate
}

// PinnedHost is dsn's host, as pinned, when the trust profile a connection
// opened now uses for it (Trust) is that host's pin (trustprofile.PinName).
// ok is false otherwise, and for a string pgx cannot parse.
func PinnedHost(dsn string) (p Pinned, ok bool) {
	cfg, err := pgconn.ParseConfig(dsn)
	if err != nil {
		return Pinned{}, false
	}
	a := explainConfig(cfg, Trust())
	host := trustprofile.NormalizeHost(cfg.Host)
	if a.Profile == nil || a.Profile.Name != trustprofile.PinName(host) {
		return Pinned{}, false
	}
	return Pinned{Host: host, Port: int(cfg.Port), Roots: a.Profile.Certificates()}, true
}

// ConnectNeutral is Connect seen through driver-free types
// (pgquerier.NeutralConn): a nil Closer with the error when it fails.
func ConnectNeutral(ctx context.Context, dsn string) (pgquerier.Closer, error) {
	conn, err := Connect(ctx, dsn)
	if err != nil {
		return nil, err
	}
	return pgquerier.NeutralConn(conn), nil
}

// CertificateNotVerified reports whether err is a server certificate that
// did not verify (trustprofile.CertificateNotVerified).
func CertificateNotVerified(err error) bool { return trustprofile.CertificateNotVerified(err) }

// WithCertificateHint is err, when it is a certificate of dsn's host that
// did not verify, with what can fix it: the host's CA as a trust profile;
// or, when the connection names its own roots or does not use verify-full
// (no profile applies then), the connection string's sslrootcert. Any
// other err is returned as it is.
func WithCertificateHint(dsn string, err error) error {
	if !CertificateNotVerified(err) {
		return err
	}
	a := trustprofile.Applied{Host: "the database's host", Applies: trustprofile.AppliesSystem}
	if cfg, perr := pgconn.ParseConfig(dsn); perr == nil && cfg.Host != "" {
		a = explainConfig(cfg, Trust())
	}
	switch a.Applies {
	case trustprofile.AppliesRootCert:
		return fmt.Errorf("%w; the certificate of %s does not verify against the roots the connection names (sslrootcert, PGSSLROOTCERT or "+
			"~/.postgresql/root.crt), and no trust profile applies while it names them: fix that root file", err, a.Host)
	case trustprofile.AppliesNotVerified:
		return fmt.Errorf("%w; the certificate of %s does not verify, and trust profiles apply only with sslmode=verify-full: "+
			"trust its certificate authority on the page basalt init opens (basalt init --remote on an agent-operated engine)", err, a.Host)
	case trustprofile.AppliesProfile, trustprofile.AppliesSystem:
	}
	return fmt.Errorf("%w; the certificate of %s does not verify: trust its certificate authority on the page basalt init opens "+
		"(basalt init --remote on an agent-operated engine)", err, a.Host)
}

// apply sets DefaultMode unless dsn names a mode itself (pgx has already
// parsed it into cfg then).
func apply(dsn string, cfg *pgx.ConnConfig) {
	if strings.Contains(dsn, execModeKey) {
		return
	}
	cfg.DefaultQueryExecMode = DefaultMode
}
