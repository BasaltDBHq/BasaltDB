package pgdial

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/basaltdbhq/basaltdb/internal/core/channel"
	"github.com/basaltdbhq/basaltdb/internal/core/controlplane"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant"
	coretrust "github.com/basaltdbhq/basaltdb/internal/core/trustprofile"
	"github.com/basaltdbhq/basaltdb/internal/platform/provider/supabase"
	"github.com/basaltdbhq/basaltdb/pkg/trustprofile"
)

// Relay is the database relay that carries the engine's connections to
// the one database its grant names (CONTRACT.md, Database relay), with the
// engine's signing key that answers the relay's challenge. The pool dials
// through it only for that database's host and port; every other
// connection is direct, as before.
type Relay struct {
	// Token is the grant as the connect service issued it
	// (a compact JWS, typ basalt-db-relay-grant.v1+jwt). It names the database
	// host: never log it.
	Token  string
	Signer channel.Signer
	// grant is Token parsed (parsed).
	grant relaygrant.Grant
	// Observe, when set, is told how each dial through the relay ended:
	// nil once the relay answered READY, else why not (a
	// *RelayClosedError for a close code). It is never handed the grant.
	Observe func(error)
	// Reserve, when set, is the agent's one spare relay connection: the
	// engine's own single connections (ConnectEngine) hold it, one at a
	// time, while the pool is sized one below the grant's limit.
	Reserve *Reserve
	// Expires, when set, is when the grant runs out by this machine's
	// clock (the time the engine received it plus its life): the pool
	// retires a connection before it, and the relay's close at it is
	// routine. Zero uses the grant's own exp.
	Expires time.Time
	// Logins, when set, is the agent's first-login gate: the pool's
	// connections log in one at a time until one succeeds, and a password
	// the database refused is not sent again (LoginGate).
	Logins *LoginGate
	// Refused, when set, is why the grant is final: every dial fails with
	// it at once and no byte reaches the relay (a renewal the connect
	// service refused: no new grant will come). For a direct access's
	// grant, which never dials the relay, every connection to the grant's
	// host and port fails with it before it dials the database.
	Refused error
	// Direct is set while the engine reaches a relay grant's database
	// directly, because the network is no longer web-only: the grant is
	// never presented, and Refused stops the connection as for a direct
	// access's grant.
	Direct bool
	// url replaces wss://<relayHost>/v1/engines/<engineId>/database, for
	// development and tests: a ws:// URL on a loopback address only.
	url string
	// openTimeout replaces relayOpenTimeout and connectTimeout
	// relayConnectTimeout, for tests; zero is the default.
	openTimeout, connectTimeout time.Duration
}

// NewRelay is the relay that carries the connections token grants,
// answering its challenge with signer. url is engine.json relayUrl ("" for
// the grant's own relay host): a ws:// URL on a loopback address, checked
// again on every dial.
func NewRelay(token string, signer channel.Signer, url string) *Relay {
	return &Relay{Token: token, Signer: signer, url: url}
}

// expires is when the connection's grant runs out by this machine's clock.
func (r *Relay) expires() time.Time {
	if !r.Expires.IsZero() {
		return r.Expires
	}
	return r.grant.ExpiresAt
}

// parsed is r with its token read. A token that is not a grant refuses
// every connection of the pool: the engine never guesses where it points.
func (r *Relay) parsed() (*Relay, error) {
	g, err := relaygrant.Parse(r.Token)
	if err != nil {
		return nil, fmt.Errorf("pgdial: %w", err)
	}
	p := *r
	p.grant = g
	return &p, nil
}

// RelaySource is one agent's relay: the relay with that agent's own grant
// for a new connection, or nil when the agent has none (the connection is
// then direct). It is asked once per connection, with the connection's
// context. A connection the grant does not name is direct too: one agent's
// grant never carries another agent's connections, since each source holds
// only its own agent's grant.
type RelaySource func(ctx context.Context) *Relay

// Why a connection the grant names does not go through the relay. Each is
// refused: the engine never connects directly instead, and never sends a
// byte to the relay.
var (
	// ErrRelayNotVerifyFull: the connection does not use
	// sslmode=verify-full, the only mode the relay path allows.
	ErrRelayNotVerifyFull = errors.New("pgdial: the database relay carries only sslmode=verify-full connections")
	// ErrRelayHost: no built-in trust profile covers the host, or the
	// relay does not serve it.
	ErrRelayHost = errors.New("pgdial: the database relay carries only hosts a built-in trust profile covers")
	// ErrRelayMultiHost: the connection string names more than one host.
	ErrRelayMultiHost = errors.New("pgdial: the database relay carries a connection to one host only")
	// ErrRelayDirectTLS: the connection asks for sslnegotiation=direct;
	// the relay expects Postgres's SSLRequest first.
	ErrRelayDirectTLS = errors.New("pgdial: the database relay carries only sslnegotiation=postgres connections")
	// ErrRelayGrantProtocol: the grant is for another protocol than
	// POSTGRES, or for a port Postgres does not use through the relay.
	ErrRelayGrantProtocol = errors.New("pgdial: the database relay grant is not for Postgres on port 5432 or 6543")
	// ErrRelayEngine: the grant is for another engine.
	ErrRelayEngine = errors.New("pgdial: the database relay grant is for another engine")
)

// relayConfig makes cfg, a connection to the grant's host and port, go
// through r (CONTRACT.md, Database relay, The invariant): verify-full on
// the database's own host name, the built-in profile's roots and nothing
// else (not the system's, not a root the string names, not a pin), the
// channel binding the profile's host shape calls for, and a dial hook in
// place of pgx's own, so the dial goes to the relay and the TLS server
// name stays the database host.
func (r *Relay) relayConfig(cfg *pgconn.Config, set *trustprofile.Set) error {
	if r.grant.Protocol != relaygrant.ProtocolPostgres || !slices.Contains(relayPorts, r.grant.Port) {
		return ErrRelayGrantProtocol
	}
	t := cfg.TLSConfig
	for _, fb := range cfg.Fallbacks {
		if fb.Host != cfg.Host || fb.Port != cfg.Port {
			return ErrRelayMultiHost
		}
	}
	if cfg.SSLNegotiation == "direct" {
		return ErrRelayDirectTLS
	}
	if len(cfg.Fallbacks) > 0 || t == nil || t.InsecureSkipVerify || t.VerifyPeerCertificate != nil || t.ServerName != cfg.Host {
		return ErrRelayNotVerifyFull
	}
	rt, ok := coretrust.Relay(cfg.Host, set)
	if !ok {
		return ErrRelayHost
	}
	binding, ok := relayBinding(rt.Profile, cfg.Host)
	if !ok {
		return ErrRelayHost
	}
	if r.Signer == nil || r.grant.EngineID != channel.EngineIDOf(r.Signer.PublicKeySPKI()) {
		return ErrRelayEngine
	}
	t.RootCAs = rt.Roots
	t.VerifyConnection = nil
	cfg.ChannelBinding = binding
	// The relay resolves the host; the bot's own resolver may answer every
	// name with a fake address, and pgx would dial what it answers.
	cfg.LookupFunc = func(_ context.Context, host string) ([]string, error) { return []string{host}, nil }
	// A connection dials once, for its login. pgx dials again through the
	// same config to send a CancelRequest when it closes a connection that
	// broke (asyncClose), and that config holds the grant the connection
	// opened with, which a renewal has replaced and which may have run out:
	// the relay refuses it GRANT_EXPIRED, and the refusal reads as a grant
	// the engine must renew. The relay carries no cancel (the connection's
	// close ends the statement), so the second dial opens no socket.
	cfg.DialFunc = oneDial(r.dial)
	// Past READY the relay could still stall the SSLRequest, the
	// handshake or the login; pgx bounds none of them unless the string
	// sets connect_timeout, and a stalled connect would hold one of the
	// grant's few connections.
	if cfg.ConnectTimeout == 0 {
		cfg.ConnectTimeout = relayConnectTimeout
		if r.connectTimeout > 0 {
			cfg.ConnectTimeout = r.connectTimeout
		}
	}
	return nil
}

// errRelaySecondDial is the dial pgx makes through a connection's config
// after its login (a CancelRequest): the relay path opens no second socket
// for one connection.
var errRelaySecondDial = errors.New("pgdial: the database relay opens one socket for a connection; a cancel request is not sent through it")

// oneDial is dial for one connection's login: the first call dials, every
// later call fails with errRelaySecondDial, with no socket and nothing told
// to Observe.
func oneDial(dial pgconn.DialFunc) pgconn.DialFunc {
	var used atomic.Bool
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		if used.Swap(true) {
			return nil, errRelaySecondDial
		}
		return dial(ctx, network, addr)
	}
}

// relayPorts are the ports the relay carries for protocol POSTGRES.
var relayPorts = []int{5432, 6543}

// The channel_binding values the relay path sets.
const (
	// bindingRequire: the host offers SCRAM-SHA-256-PLUS, and a login
	// without it fails.
	bindingRequire = "require"
	// bindingDisable: the host does not offer it, and verify-full alone
	// guards the connection.
	bindingDisable = "disable"
)

// relayBinding is the channel_binding for host, covered by the built-in
// profile named profile, and false when the relay does not carry host.
// It is chosen from the host's shape, never probed through the relay. In
// the first version that is Supabase alone: a project's own host
// db.<ref>.supabase.co offers channel binding, its pooler does not.
func relayBinding(profile, host string) (string, bool) {
	if profile != "supabase" {
		return "", false
	}
	switch {
	case supabase.DirectHost(host):
		return bindingRequire, true
	case supabase.PoolerHost(host):
		return bindingDisable, true
	}
	return "", false
}

// The relay's text messages (relay-message.schema.json).
const (
	msgGrant     = "GRANT"
	msgChallenge = "CHALLENGE"
	msgAuth      = "AUTH"
	msgReady     = "READY"
	// controlMax bounds a text message.
	controlMax = 4 << 10
	// challengeBytes is the relay's challenge, decoded.
	challengeBytes = 32
	// engineKeyHeader carries the engine's signing key on the upgrade.
	engineKeyHeader = "basalt-engine-key"
)

// dial opens a socket to the relay for one Postgres connection and runs
// the opening exchange (CONTRACT.md, Database relay, The socket): the
// grant, the relay's challenge, the engine's signature, READY. The
// returned conn carries the connection's raw bytes; pgx's own network and
// address are not used.
func (r *Relay) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if r.Refused != nil {
		return nil, r.Refused
	}
	c, err := r.dialOnce(ctx, network, addr)
	if r.Observe != nil {
		r.Observe(err)
	}
	return c, err
}

// relayOpenTimeout bounds the socket's opening, from the dial to READY:
// pgx sets no connect timeout of its own unless the connection string
// names one, and a relay that accepts and then says nothing would hold
// the pool's connect for good.
const relayOpenTimeout = 15 * time.Second

// relayConnectTimeout bounds a whole connect through the relay, opening,
// TLS and login, when the connection string sets no connect_timeout.
const relayConnectTimeout = 30 * time.Second

func (r *Relay) dialOnce(ctx context.Context, _, _ string) (net.Conn, error) {
	timeout := relayOpenTimeout
	if r.openTimeout > 0 {
		timeout = r.openTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	endpoint, dialed, err := r.endpoint()
	if err != nil {
		return nil, err
	}
	header := http.Header{}
	header.Set(engineKeyHeader, base64.RawURLEncoding.EncodeToString(r.Signer.PublicKeySPKI()))
	//nolint:bodyclose // websocket.Dial closes the response body itself.
	ws, _, err := websocket.Dial(ctx, endpoint, &websocket.DialOptions{HTTPClient: noRedirects, HTTPHeader: header})
	if err != nil {
		return nil, fmt.Errorf("pgdial: the database relay does not answer: %w", relayError(err))
	}
	ws.SetReadLimit(controlMax)
	if err := r.open(ctx, ws, dialed); err != nil {
		_ = ws.CloseNow()
		return nil, err
	}
	return newRelayConn(ws, dialed, r.Observe, r.expires()), nil
}

// noRedirects fails the upgrade on a redirect: following one would send
// the engine's key header, and then the grant that names the database
// host, wherever the relay pointed.
var noRedirects = &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

// endpoint is the relay's URL and the host it names, the one the engine's
// signature covers.
func (r *Relay) endpoint() (endpoint, host string, err error) {
	if r.url == "" {
		if !controlplane.IsRelayHost(r.grant.RelayHost) {
			return "", "", errors.New("pgdial: the grant names a database relay this engine does not know")
		}
		return "wss://" + r.grant.RelayHost + "/v1/engines/" + r.grant.EngineID + "/database", r.grant.RelayHost, nil
	}
	u, err := url.Parse(r.url)
	if err != nil || u.Scheme != "ws" || !loopback(u.Hostname()) {
		return "", "", errors.New("pgdial: a database relay URL override must be ws:// on a loopback address")
	}
	return r.url, u.Hostname(), nil
}

// loopback reports whether host is one of the loopback hosts relayUrl may
// name: 127.0.0.1, ::1 or localhost, as config.CheckRelayURL accepts.
func loopback(host string) bool {
	switch strings.ToLower(host) {
	case "127.0.0.1", "::1", "localhost":
		return true
	}
	return false
}

// open runs the exchange before READY. A message out of place, a field the
// schema does not name or a malformed challenge ends it: nothing the relay
// sends can name a root, a pin or a mode.
func (r *Relay) open(ctx context.Context, ws *websocket.Conn, dialed string) error {
	if err := writeJSON(ctx, ws, map[string]any{"type": msgGrant, "version": 1, "grant": r.Token}); err != nil {
		return err
	}
	var ch struct {
		Type      string `json:"type"`
		Challenge string `json:"challenge"`
	}
	if err := readJSON(ctx, ws, &ch); err != nil {
		return err
	}
	if ch.Type != msgChallenge || !challengePattern.MatchString(ch.Challenge) {
		return errRelayProtocol
	}
	if raw, err := base64.RawURLEncoding.Strict().DecodeString(ch.Challenge); err != nil || len(raw) != challengeBytes {
		return errRelayProtocol
	}
	sig, err := r.Signer.Sign(channel.ContextDBRelayAuth, channel.DBRelayAuthBody(ch.Challenge, r.grant.GrantID, dialed))
	if err != nil {
		return err
	}
	if err := writeJSON(ctx, ws, map[string]any{"type": msgAuth, "version": 1, "sig": base64.RawURLEncoding.EncodeToString(sig)}); err != nil {
		return err
	}
	var ready struct {
		Type string `json:"type"`
	}
	if err := readJSON(ctx, ws, &ready); err != nil {
		return err
	}
	if ready.Type != msgReady {
		return errRelayProtocol
	}
	return nil
}

// challengePattern is the challenge's form in relay-message.schema.json:
// 32 bytes in base64url, nothing else, so no extra line is ever signed.
var challengePattern = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)

// errRelayProtocol is a relay message out of place or not in the
// contract's form.
var errRelayProtocol = errors.New("pgdial: the database relay sent a message out of place")

// RelayClosedError is the relay closing the socket with one of its close
// codes (CONTRACT.md, Database relay, Close codes). The reason is the
// relay's text and decides nothing: it is kept only so a close
// DATABASE_UNREACHABLE can name the address the relay dialed.
type RelayClosedError struct {
	Code int
	// Reason is the close reason as the relay sent it.
	Reason string
}

// The relay's close codes the engine acts on.
const (
	closeGrantExpired        = 4100
	closeDatabaseUnreachable = 4105
	closeAddressRefused      = 4107
)

// relayCloseNames are the relay's close codes.
var relayCloseNames = map[int]string{
	4100: "GRANT_EXPIRED",
	4101: "GRANT_INVALID",
	4102: "CONNECTION_LIMIT",
	4103: "BYTE_LIMIT",
	4104: "PROTOCOL",
	4105: "DATABASE_UNREACHABLE",
	4106: "RATE_LIMITED",
	4107: "ADDRESS_REFUSED",
}

// Name is the close code's name, "" for a code the contract does not list.
func (e *RelayClosedError) Name() string { return relayCloseNames[e.Code] }

// GrantExpired reports whether the relay closed the connection at its
// grant's expiry, or on a revoke (GRANT_EXPIRED).
func (e *RelayClosedError) GrantExpired() bool { return e.Code == closeGrantExpired }

// The reach reasons a relay close maps to (CONTRACT.md, Connect, The reach
// check).
const (
	reachAddressRefused = "ADDRESS_REFUSED"
	reachNoRoute        = "NO_ROUTE"
)

// ReachReason is the reach reason of a close that says what the relay found
// at the database: 4107 is ADDRESS_REFUSED and 4105 is NO_ROUTE. Any other
// close is about the relay or the grant, not the database: "".
func (e *RelayClosedError) ReachReason() string {
	switch e.Code {
	case closeAddressRefused:
		return reachAddressRefused
	case closeDatabaseUnreachable:
		return reachNoRoute
	}
	return ""
}

// Address is the address the relay dialed, from a DATABASE_UNREACHABLE
// reason of the form "DATABASE_UNREACHABLE <ip>:<port>" (or
// "[<ipv6>]:<port>"). It is "" for any other close, for the plain reason
// (the host did not resolve) and for a reason that is not an address: the
// relay's text is never trusted.
func (e *RelayClosedError) Address() string {
	if e.Code != closeDatabaseUnreachable {
		return ""
	}
	rest, ok := strings.CutPrefix(e.Reason, "DATABASE_UNREACHABLE ")
	if !ok {
		return ""
	}
	ap, err := netip.ParseAddrPort(rest)
	// A zone is free text, port 0 is no port, and a non-global address is
	// not one the relay dialed: none of it is shown.
	if err != nil || ap.Addr().Zone() != "" || ap.Port() == 0 || !ap.Addr().IsGlobalUnicast() {
		return ""
	}
	return ap.String()
}

func (e *RelayClosedError) Error() string {
	if n := e.Name(); n != "" {
		return "the database relay closed the connection: " + n
	}
	return "the database relay closed the connection with code " + strconv.Itoa(e.Code)
}

// relayError is err with a close from the relay as a RelayClosedError.
func relayError(err error) error {
	var ce websocket.CloseError
	if errors.As(err, &ce) {
		return &RelayClosedError{Code: int(ce.Code), Reason: ce.Reason}
	}
	return err
}

// Pool settings on the relay path (CONTRACT.md, Database relay, Limits): the
// relay closes a connection at its grant's exp, at its 30-minute lifetime and
// after 10 idle minutes, so the pool retires its connections before each.
const (
	// RelayRetireBeforeExpiry retires a pooled connection this long before
	// the exp of the grant it opened with, when it is next handed out or
	// given back: a new connection uses the renewed grant, and a statement
	// is not cut by the relay's close at that exp. A connection opened less
	// than this long ago is kept to the end (a grant that could not be
	// renewed), so the pool never dials in a loop.
	RelayRetireBeforeExpiry = time.Minute
	// RelayConnLifetime and RelayConnLifetimeJitter retire a connection
	// after 25 to 27 minutes, below the relay's 30.
	RelayConnLifetime       = 25 * time.Minute
	RelayConnLifetimeJitter = 2 * time.Minute
	// RelayConnIdleTime closes a connection idle for 5 minutes, below the
	// relay's 10-minute idle timeout.
	RelayConnIdleTime = 5 * time.Minute
)

// RelayMaxStatementTimeout is the longest statement timeout on the relay
// path: below the relay's 10-minute idle timeout, which closes a connection
// whose statement is still running with no bytes in either direction.
const RelayMaxStatementTimeout = 9 * time.Minute

// OnRelayPath reports whether a connection with cc's host and port goes
// through relay's grant.
func OnRelayPath(ctx context.Context, cc *pgx.ConnConfig, relay RelaySource) bool {
	_, ok := relayFor(ctx, cc.Host, int(cc.Port), relay)
	return ok
}

func relayFor(ctx context.Context, host string, port int, relay RelaySource) (*Relay, bool) {
	if relay == nil {
		return nil, false
	}
	r := relay(ctx)
	if r == nil {
		return nil, false
	}
	p, err := r.parsed()
	if err != nil || p.grant.Direct || p.Direct || !p.grant.Matches(host, port) {
		return nil, false
	}
	return p, true
}

// ApplyRelayPool fits cfg, a pool config from PoolConfig, to the relay
// when relay's grant names cfg's host and port: at most one connection
// below the grant's open-connection limit (the engine's single connections
// share the one it leaves, see Reserve; the pool never grows past the size
// the caller set), and connections retired before the relay closes
// them. It reports whether the pool is on the relay path; any other pool
// (nil relay, no grant, another database) is left as it is.
func ApplyRelayPool(ctx context.Context, cfg *pgxpool.Config, relay RelaySource) bool {
	p, ok := relayFor(ctx, cfg.ConnConfig.Host, int(cfg.ConnConfig.Port), relay)
	if !ok {
		return false
	}
	if n := int32(p.grant.Limits.OpenConnections) - 1; n >= 1 && n < cfg.MaxConns {
		cfg.MaxConns = n
	}
	if cfg.MinConns > cfg.MaxConns {
		cfg.MinConns = cfg.MaxConns
	}
	cfg.MaxConnLifetime = RelayConnLifetime
	cfg.MaxConnLifetimeJitter = RelayConnLifetimeJitter
	cfg.MaxConnIdleTime = RelayConnIdleTime
	prepare, release := cfg.PrepareConn, cfg.AfterRelease
	cfg.PrepareConn = func(ctx context.Context, c *pgx.Conn) (bool, error) {
		if retiring(c.PgConn().Conn(), wallNow()) {
			return false, nil
		}
		if prepare != nil {
			return prepare(ctx, c)
		}
		return true, nil
	}
	cfg.AfterRelease = func(c *pgx.Conn) bool {
		if retiring(c.PgConn().Conn(), wallNow()) {
			return false
		}
		if release != nil {
			return release(c)
		}
		return true
	}
	return true
}

// retiring reports whether c, a pooled connection, goes through the relay
// and is due to retire at now: within RelayRetireBeforeExpiry of the exp of
// the grant it opened with, and opened at least that long ago.
func retiring(c net.Conn, now time.Time) bool {
	rc := relayConnOf(c)
	if rc == nil || rc.expires.IsZero() {
		return false
	}
	return !now.Before(rc.expires.Add(-RelayRetireBeforeExpiry)) && now.Sub(rc.opened) >= RelayRetireBeforeExpiry
}

// relayConnOf is the relay socket under c, the net.Conn of a pgx
// connection (TLS over the reserve's or the login gate's wrapper over the
// socket), or nil for a direct connection.
func relayConnOf(c net.Conn) *relayConn {
	for {
		switch v := c.(type) {
		case *relayConn:
			return v
		case *tls.Conn:
			c = v.NetConn()
		case *slotConn:
			c = v.Conn
		case *gateConn:
			c = v.Conn
		default:
			return nil
		}
	}
}

// Reserve is one agent's spare relay connection: ConnectEngine's single
// connections take it one at a time, waiting with their context, so the
// pool plus the singles never pass the grant's open-connection limit.
type Reserve struct{ slot chan struct{} }

// NewReserve is an agent's Reserve.
func NewReserve() *Reserve { return &Reserve{slot: make(chan struct{}, 1)} }

// wrap is dial that first takes the slot and gives it back when the
// connection it opened closes, or when the dial fails.
func (r *Reserve) wrap(dial pgconn.DialFunc) pgconn.DialFunc {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		select {
		case r.slot <- struct{}{}:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
		var once sync.Once
		release := func() { once.Do(func() { <-r.slot }) }
		c, err := dial(ctx, network, addr)
		if err != nil {
			release()
			return nil, err
		}
		return &slotConn{Conn: c, release: release}, nil
	}
}

type slotConn struct {
	net.Conn
	release func()
}

func (c *slotConn) Close() error {
	err := c.Conn.Close()
	c.release()
	return err
}
