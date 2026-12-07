package pgdial

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/channel"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant/relaygranttest"
	coretrust "github.com/basaltdbhq/basaltdb/internal/core/trustprofile"
	"github.com/basaltdbhq/basaltdb/internal/testkit/trusttest"
	"github.com/basaltdbhq/basaltdb/pkg/trustprofile"
)

// The engine's side of the database relay (CONTRACT.md, Database relay,
// Tests the relay path must pass), against a relay written in the test: it
// runs the opening exchange and then plays the database, honest or
// hostile, on the socket's bytes. Nothing leaves the process.

const (
	relayDirect = "db.abcdefghijklmnopqrst.supabase.co"
	relayPooler = "aws-0-eu-central-1.pooler.supabase.com"
)

// testCA is a certificate authority for the tests.
type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newCA(t *testing.T) testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "relay test root"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return testCA{cert: cert, key: key}
}

// leaf is a server certificate for host that ca signed.
func (ca testCA) leaf(t *testing.T, host string) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: host}, DNSNames: []string{host},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	require.NoError(t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// seen is what the relay's database side saw.
type seen struct {
	mu        sync.Mutex
	sockets   int
	authOK    bool
	sni       string
	tlsDone   bool
	startup   bool
	afterNo   int
	pingError error
	pinged    bool
	password  bool
	// grants are the grant tokens the sockets presented, in order.
	grants []string
}

func (s *seen) set(f func(*seen)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(s)
}

func (s *seen) get() seen {
	s.mu.Lock()
	defer s.mu.Unlock()
	return seen{sockets: s.sockets, authOK: s.authOK, sni: s.sni, tlsDone: s.tlsDone, startup: s.startup, afterNo: s.afterNo, pingError: s.pingError, pinged: s.pinged, password: s.password, grants: slices.Clone(s.grants)}
}

// opening is the relay's side of the exchange before READY; it returns
// false when it ended the socket itself.
type opening func(ctx context.Context, ws *websocket.Conn, s *seen, spki []byte) bool

// database plays the database on the socket's bytes after READY.
type database func(c net.Conn, s *seen)

// fakeRelay serves the relay socket and returns its ws:// URL for engine.
func fakeRelay(t *testing.T, engine *channel.EngineKeys, open opening, db database) (string, *seen) {
	t.Helper()
	s := &seen{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ws, err := websocket.Accept(w, r, nil)
		if err != nil {
			return
		}
		defer func() { _ = ws.CloseNow() }()
		s.set(func(s *seen) { s.sockets++ })
		spki, err := base64.RawURLEncoding.DecodeString(r.Header.Get(engineKeyHeader))
		if err != nil || r.URL.Path != "/v1/engines/"+channel.EngineIDOf(spki)+"/database" {
			_ = ws.Close(4101, "GRANT_INVALID")
			return
		}
		if !open(r.Context(), ws, s, spki) {
			return
		}
		if db != nil {
			db(websocket.NetConn(r.Context(), ws, websocket.MessageBinary), s)
		}
	}))
	t.Cleanup(srv.Close)
	return "ws://" + strings.TrimPrefix(srv.URL, "http://") + "/v1/engines/" + engine.EngineID() + "/database", s
}

// honestOpening checks the grant message and the engine's signature as the
// relay does, then sends READY.
func honestOpening(ctx context.Context, ws *websocket.Conn, s *seen, spki []byte) bool {
	var g struct {
		Type    string `json:"type"`
		Version int    `json:"version"`
		Grant   string `json:"grant"`
	}
	if readText(ctx, ws, &g) != nil || g.Type != msgGrant || g.Version != 1 {
		return false
	}
	grant, err := relaygrant.Parse(g.Grant)
	if err != nil {
		return false
	}
	s.set(func(s *seen) { s.grants = append(s.grants, g.Grant) })
	challenge := make([]byte, challengeBytes)
	_, _ = rand.Read(challenge)
	ch := base64.RawURLEncoding.EncodeToString(challenge)
	if sendText(ctx, ws, map[string]string{"type": msgChallenge, "challenge": ch}) != nil {
		return false
	}
	var a struct {
		Type    string `json:"type"`
		Version int    `json:"version"`
		Sig     string `json:"sig"`
	}
	if readText(ctx, ws, &a) != nil || a.Type != msgAuth {
		return false
	}
	sig, err := base64.RawURLEncoding.DecodeString(a.Sig)
	if err != nil {
		return false
	}
	if channel.VerifyKeySignature(spki, channel.ContextDBRelayAuth, channel.DBRelayAuthBody(ch, grant.GrantID, "127.0.0.1"), sig) != nil {
		_ = ws.Close(4101, "GRANT_INVALID")
		return false
	}
	s.set(func(s *seen) { s.authOK = true })
	return sendText(ctx, ws, map[string]string{"type": msgReady}) == nil
}

func readText(ctx context.Context, ws *websocket.Conn, v any) error {
	_, data, err := ws.Read(ctx)
	if err != nil {
		return err
	}
	return json.Unmarshal(data, v)
}

func sendText(ctx context.Context, ws *websocket.Conn, v any) error {
	data, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return ws.Write(ctx, websocket.MessageText, data)
}

// readSSLRequest reads Postgres's 8-byte SSLRequest.
func readSSLRequest(c net.Conn) bool {
	var req [8]byte
	if _, err := io.ReadFull(c, req[:]); err != nil {
		return false
	}
	return binary.BigEndian.Uint32(req[4:]) == 80877103
}

// tlsDatabase answers the SSLRequest, completes TLS with cert, records the
// server name the engine asked for and whether a startup message came, and
// refuses the password.
func tlsDatabase(cert tls.Certificate) database {
	return tlsDatabaseAsking(cert, pgError("28P01", "password authentication failed"))
}

// tlsDatabaseAsking is tlsDatabase answering the startup message with
// answer, then recording whether a password message ('p') came.
func tlsDatabaseAsking(cert tls.Certificate, answer []byte) database {
	return func(c net.Conn, s *seen) {
		defer func() { _ = c.Close() }()
		if !readSSLRequest(c) {
			return
		}
		if _, err := c.Write([]byte{'S'}); err != nil {
			return
		}
		cfg := &tls.Config{MinVersion: tls.VersionTLS12, GetConfigForClient: func(hi *tls.ClientHelloInfo) (*tls.Config, error) {
			s.set(func(s *seen) { s.sni = hi.ServerName })
			return nil, nil
		}, Certificates: []tls.Certificate{cert}}
		tc := tls.Server(c, cfg)
		if tc.Handshake() != nil {
			return
		}
		s.set(func(s *seen) { s.tlsDone = true })
		// After the handshake, the first message is the startup message:
		// a length, then the rest.
		_ = tc.SetReadDeadline(time.Now().Add(5 * time.Second))
		var n [4]byte
		if _, err := io.ReadFull(tc, n[:]); err != nil {
			return
		}
		s.set(func(s *seen) { s.startup = true })
		if _, err := io.CopyN(io.Discard, tc, int64(binary.BigEndian.Uint32(n[:]))-4); err != nil {
			return
		}
		if _, err := tc.Write(answer); err != nil {
			return
		}
		var typ [1]byte
		if _, err := io.ReadFull(tc, typ[:]); err == nil && typ[0] == 'p' {
			s.set(func(s *seen) { s.password = true })
		}
	}
}

// authRequest is an AuthenticationRequest message: code, then body.
func authRequest(code uint32, body []byte) []byte {
	out := make([]byte, 9, 9+len(body))
	out[0] = 'R'
	binary.BigEndian.PutUint32(out[1:], uint32(8+len(body)))
	binary.BigEndian.PutUint32(out[5:], code)
	return append(out, body...)
}

func pgError(code, msg string) []byte {
	body := []byte("SFATAL\x00VFATAL\x00C" + code + "\x00M" + msg + "\x00\x00")
	out := make([]byte, 5, 5+len(body))
	out[0] = 'E'
	binary.BigEndian.PutUint32(out[1:], uint32(len(body)+4))
	return append(out, body...)
}

// relayFixture is an engine, its grant for host and port, and the trust
// profiles with the Supabase built-in rooted at ca.
type relayFixture struct {
	keys *channel.EngineKeys
	ca   testCA
	set  *trustprofile.Set
}

func newRelayFixture(t *testing.T) relayFixture {
	t.Helper()
	keys, err := channel.GenerateEngineKeys(time.Now)
	require.NoError(t, err)
	ca := newCA(t)
	return relayFixture{keys: keys, ca: ca, set: trusttest.Set(t, map[string][]*x509.Certificate{"supabase": {ca.cert}})}
}

func (f relayFixture) relay(t *testing.T, host string, port int, url string) *Relay {
	t.Helper()
	r, err := (&Relay{Token: relaygranttest.Token(t, relaygranttest.For(f.keys.EngineID(), host, port)), Signer: f.keys, url: url}).parsed()
	require.NoError(t, err)
	return r
}

func relayDSN(host string, port int, params string) string {
	u := url.URL{Scheme: "postgres", User: url.UserPassword("agent", "secret"), Host: net.JoinHostPort(host, strconv.Itoa(port)), Path: "/postgres", RawQuery: params}
	return u.String()
}

// connect opens one pool connection to dsn with r and the fixture's trust.
func (f relayFixture) connect(t *testing.T, dsn string, r *Relay) error {
	t.Helper()
	cfg, err := poolConfig(dsn, func() *trustprofile.Set { return f.set }, func(context.Context) *Relay { return r })
	require.NoError(t, err)
	cfg.ConnConfig.ConnectTimeout = 5 * time.Second
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	require.NoError(t, err)
	defer pool.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	return pool.Ping(ctx)
}

// An honest relay: the engine signs the challenge for the grant and the
// relay it dialed, runs TLS inside the socket, verifies the database's
// certificate against the built-in profile and asks for the database host
// by name, not the relay's. The fake database refuses the password, which
// the engine can only read after a verified handshake.
func TestRelayCarriesVerifiedTLSNamedForTheDatabaseHost(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		host string
		port int
	}{{relayDirect, 5432}, {relayPooler, 6543}} {
		f := newRelayFixture(t)
		url, s := fakeRelay(t, f.keys, honestOpening, tlsDatabase(f.ca.leaf(t, tc.host)))
		err := f.connect(t, relayDSN(tc.host, tc.port, "sslmode=verify-full"), f.relay(t, tc.host, tc.port, url))
		var pgErr *pgconn.PgError
		require.ErrorAs(t, err, &pgErr, tc.host)
		require.Equal(t, "28P01", pgErr.Code)
		got := s.get()
		require.True(t, got.authOK, "the relay checked the engine's signature")
		require.Equal(t, tc.host, got.sni, "the TLS server name is the database host, not the relay's")
		require.True(t, got.startup)
	}
}

// The relay path's TLS config: the database host's name, the built-in
// profile's own roots (a root the string names is dropped), and channel
// binding from the host's shape. Pinned so a pgx upgrade cannot move the
// server name to the dialed address.
func TestRelayConfigKeepsTheDatabaseHostAndOnlyBuiltInRoots(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	other := newCA(t)
	rootFile := filepath.Join(t.TempDir(), "root.crt")
	require.NoError(t, os.WriteFile(rootFile, trusttest.PEM(other.cert), 0o600))
	own := x509.NewCertPool()
	own.AddCert(f.ca.cert)
	for host, binding := range map[string]string{relayDirect: bindingRequire, relayPooler: bindingDisable} {
		for _, params := range []string{"sslmode=verify-full", "sslmode=verify-full&sslrootcert=" + rootFile, "sslmode=verify-full&channel_binding=disable"} {
			cfg, err := pgconn.ParseConfig(relayDSN(host, 5432, params))
			require.NoError(t, err)
			require.NoError(t, f.relay(t, host, 5432, "").relayConfig(cfg, f.set), params)
			require.Equal(t, host, cfg.TLSConfig.ServerName)
			require.False(t, cfg.TLSConfig.InsecureSkipVerify)
			require.True(t, cfg.TLSConfig.RootCAs.Equal(own), "the profile's roots alone: %s", params)
			require.Equal(t, binding, cfg.ChannelBinding, params)
			addrs, err := cfg.LookupFunc(context.Background(), host)
			require.NoError(t, err)
			require.Equal(t, []string{host}, addrs, "no lookup on the bot's resolver")
		}
	}
}

// A hostile relay with its own certificate for the database host, signed
// by a root the engine lacks: refused, and no byte after the handshake
// reaches it. One with a certificate from the trusted root for another
// host, or one that forwards to another server with a valid certificate
// for that server's own name: refused on the host name.
func TestRelayRefusesACertificateTheBuiltInProfileDoesNotVerify(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	for name, cert := range map[string]tls.Certificate{
		"its own root":        newCA(t).leaf(t, relayDirect),
		"another host":        f.ca.leaf(t, "db.zzzzzzzzzzzzzzzzzzzz.supabase.co"),
		"another server name": f.ca.leaf(t, "relay.attacker.example"),
	} {
		url, s := fakeRelay(t, f.keys, honestOpening, tlsDatabase(cert))
		err := f.connect(t, relayDSN(relayDirect, 5432, "sslmode=verify-full"), f.relay(t, relayDirect, 5432, url))
		require.Error(t, err, name)
		require.True(t, CertificateNotVerified(err), "%s: %v", name, err)
		got := s.get()
		require.False(t, got.tlsDone, name)
		require.False(t, got.startup, "%s: no startup message, no password", name)
	}
}

// A hostile relay that answers N to the SSLRequest: the engine stops, and
// sends nothing after it in plain text.
func TestRelayRefusesAPlainTextAnswer(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	finished := make(chan struct{})
	url, s := fakeRelay(t, f.keys, honestOpening, func(c net.Conn, s *seen) {
		defer close(finished)
		defer func() { _ = c.Close() }()
		if !readSSLRequest(c) {
			return
		}
		if _, err := c.Write([]byte{'N'}); err != nil {
			return
		}
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, _ := io.Copy(io.Discard, c)
		s.set(func(s *seen) { s.afterNo = int(n) })
	})
	err := f.connect(t, relayDSN(relayDirect, 5432, "sslmode=verify-full"), f.relay(t, relayDirect, 5432, url))
	require.Error(t, err)
	select {
	case <-finished:
	case <-time.After(10 * time.Second):
		t.Fatal("the relay's database side did not finish")
	}
	got := s.get()
	require.Equal(t, 1, got.sockets)
	require.True(t, got.authOK, "the socket reached READY and the SSLRequest")
	require.Zero(t, got.afterNo, "no startup message in plain text")
}

// A hostile relay that offers a root, a pin or a lower sslmode, in its
// challenge or its close reason: nothing it sends is read for trust. A
// message with a field the contract does not name ends the exchange, and a
// close keeps only its code.
func TestRelayIgnoresTrustOfferedByTheRelay(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	offer := "sslmode=disable sslrootcert=-----BEGIN CERTIFICATE----- pin=sha256:00"
	for name, open := range map[string]opening{
		"in the challenge": func(ctx context.Context, ws *websocket.Conn, _ *seen, _ []byte) bool {
			var g map[string]any
			_ = readText(ctx, ws, &g)
			_ = sendText(ctx, ws, map[string]string{"type": msgChallenge, "challenge": strings.Repeat("A", 43), "root": offer, "sslmode": "disable"})
			_, _, _ = ws.Read(ctx)
			return false
		},
		"in place of READY": func(ctx context.Context, ws *websocket.Conn, _ *seen, _ []byte) bool {
			var g map[string]any
			_ = readText(ctx, ws, &g)
			_ = sendText(ctx, ws, map[string]string{"type": msgChallenge, "challenge": strings.Repeat("A", 43)})
			_ = readText(ctx, ws, &g)
			_ = sendText(ctx, ws, map[string]string{"type": "TRUST", "root": offer})
			_, _, _ = ws.Read(ctx)
			return false
		},
		"in a close reason": func(ctx context.Context, ws *websocket.Conn, _ *seen, _ []byte) bool {
			var g map[string]any
			_ = readText(ctx, ws, &g)
			_ = ws.Close(4101, offer)
			return false
		},
	} {
		url, _ := fakeRelay(t, f.keys, open, nil)
		r := f.relay(t, relayDirect, 5432, url)
		_, err := r.dial(context.Background(), "tcp", "ignored:5432")
		require.Error(t, err, name)
		require.NotContains(t, err.Error(), "sslmode", name)
		require.NotContains(t, err.Error(), "CERTIFICATE", name)
	}
	url, _ := fakeRelay(t, f.keys, func(ctx context.Context, ws *websocket.Conn, _ *seen, _ []byte) bool {
		var g map[string]any
		_ = readText(ctx, ws, &g)
		_ = ws.Close(4105, offer)
		return false
	}, nil)
	_, err := f.relay(t, relayDirect, 5432, url).dial(context.Background(), "tcp", "")
	var closed *RelayClosedError
	require.ErrorAs(t, err, &closed)
	require.Equal(t, "DATABASE_UNREACHABLE", closed.Name())
}

// The relay is never dialed for a setup below verify-full, a host no
// built-in profile covers or an operator's profile decides for, or a
// grant for another engine: the connection fails instead, and it is not
// made directly either.
func TestRelayIsNeverUsedOutsideItsRules(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	url, s := fakeRelay(t, f.keys, honestOpening, tlsDatabase(f.ca.leaf(t, relayDirect)))
	for _, mode := range []string{"sslmode=require", "sslmode=verify-ca", "sslmode=prefer", "sslmode=allow", "sslmode=disable", ""} {
		err := f.connect(t, relayDSN(relayDirect, 5432, mode), f.relay(t, relayDirect, 5432, url))
		require.ErrorIs(t, err, ErrRelayNotVerifyFull, mode)
	}
	for _, host := range []string{"db.example.com", "mydb.abc123.us-east-1.rds.amazonaws.com", "abcdefghijklmnopqrst.supabase.co"} {
		err := f.connect(t, relayDSN(host, 5432, "sslmode=verify-full"), f.relay(t, host, 5432, url))
		require.ErrorIs(t, err, ErrRelayHost, host)
	}
	pinned := f
	pinned.set = trusttest.Set(t, map[string][]*x509.Certificate{"supabase": {f.ca.cert}},
		trusttest.Profile(t, trustprofile.Operator, trustprofile.PinName(relayDirect), []string{"=" + relayDirect}, f.ca.cert))
	require.ErrorIs(t, pinned.connect(t, relayDSN(relayDirect, 5432, "sslmode=verify-full"), f.relay(t, relayDirect, 5432, url)), ErrRelayHost, "a pin")

	other := newRelayFixture(t)
	foreign := other.relay(t, relayDirect, 5432, url)
	foreign.Signer = f.keys
	require.ErrorIs(t, f.connect(t, relayDSN(relayDirect, 5432, "sslmode=verify-full"), foreign), ErrRelayEngine)
	broken := &Relay{Token: "eyJhbGciOiJub25lIn0.e30.", Signer: f.keys, url: url}
	require.ErrorIs(t, f.connect(t, relayDSN(relayDirect, 5432, "sslmode=verify-full"), broken), relaygrant.ErrInvalid, "a token that is not a grant")
	require.Zero(t, s.get().sockets, "the relay was never dialed")
}

// A grant whose host or port differs from the connection's is not used:
// that connection is made directly, on the direct path's rules, and the
// relay is not dialed.
func TestRelayGrantForAnotherAddressIsNotUsed(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	for name, r := range map[string]*Relay{
		"another port": f.relay(t, relayDirect, 6543, "ws://127.0.0.1:1/"),
		"another host": f.relay(t, "db.zzzzzzzzzzzzzzzzzzzz.supabase.co", 5432, "ws://127.0.0.1:1/"),
		"no relay":     nil,
	} {
		cfg, err := poolConfig(relayDSN(relayDirect, 5432, "sslmode=verify-full"), func() *trustprofile.Set { return f.set }, func(context.Context) *Relay { return r })
		require.NoError(t, err)
		cc := cfg.ConnConfig.Copy()
		require.NoError(t, cfg.BeforeConnect(context.Background(), cc), name)
		direct, _ := coretrust.Relay(relayDirect, f.set)
		require.Equal(t, "prefer", cc.ChannelBinding, "%s: pgx's default, not the relay's", name)
		require.False(t, cc.TLSConfig.RootCAs.Equal(direct.Roots), "%s: the direct path also trusts the system's roots", name)
	}
}

// The socket after READY carries bytes both ways, answers the relay's pings
// while nobody reads it (an idle pooled connection), honors deadlines, and
// reports the relay's close code.
func TestRelayConnCarriesBytesAndAnswersPingsWhileIdle(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	release := make(chan struct{})
	url, s := fakeRelay(t, f.keys, func(ctx context.Context, ws *websocket.Conn, s *seen, spki []byte) bool {
		if !honestOpening(ctx, ws, s, spki) {
			return false
		}
		// Echo one message, then ping while the engine reads nothing.
		typ, data, err := ws.Read(ctx)
		if err != nil || typ != websocket.MessageBinary {
			return false
		}
		_ = ws.Write(ctx, websocket.MessageBinary, data)
		go func() {
			for {
				if _, _, err := ws.Read(ctx); err != nil {
					return
				}
			}
		}()
		pingCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		err = ws.Ping(pingCtx)
		cancel()
		s.set(func(s *seen) { s.pingError, s.pinged = err, true })
		<-release
		_ = ws.Close(4103, "BYTE_LIMIT and some text")
		return false
	}, nil)
	conn, err := f.relay(t, relayDirect, 5432, url).dial(context.Background(), "tcp", "")
	require.NoError(t, err)
	defer func() { _ = conn.Close() }()
	_, err = conn.Write([]byte("hello"))
	require.NoError(t, err)
	got := make([]byte, 5)
	_, err = io.ReadFull(conn, got)
	require.NoError(t, err)
	require.Equal(t, "hello", string(got))

	require.Eventually(t, func() bool { return s.get().pinged }, 5*time.Second, 10*time.Millisecond)
	require.NoError(t, s.get().pingError, "an idle connection answers the relay's ping")

	require.NoError(t, conn.SetReadDeadline(time.Now().Add(50*time.Millisecond)))
	_, err = conn.Read(got)
	var ne net.Error
	require.ErrorAs(t, err, &ne)
	require.True(t, ne.Timeout())

	require.NoError(t, conn.SetReadDeadline(time.Time{}))
	close(release)
	_, err = conn.Read(got)
	var closed *RelayClosedError
	require.ErrorAs(t, err, &closed)
	require.Equal(t, "BYTE_LIMIT", closed.Name())
	require.NotContains(t, err.Error(), "some text")
}

// A URL override is for development and tests: ws:// on a loopback address
// only. Without one, the engine dials the grant's relay over wss://.
func TestRelayEndpoint(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	r := f.relay(t, relayDirect, 5432, "")
	u, host, err := r.endpoint()
	require.NoError(t, err)
	require.Equal(t, "wss://db-relay-us.basaltvault.app/v1/engines/"+f.keys.EngineID()+"/database", u)
	require.Equal(t, "db-relay-us.basaltvault.app", host)
	for _, bad := range []string{"ws://relay.example.com/x", "wss://127.0.0.1/x", "http://127.0.0.1/x", "ws://10.0.0.1/x"} {
		r.url = bad
		_, _, err := r.endpoint()
		require.Error(t, err, bad)
	}
	r.url = "ws://[::1]:9/x"
	_, host, err = r.endpoint()
	require.NoError(t, err)
	require.Equal(t, "::1", host)
}

// A project's own host is reached with channel binding required: a
// database (or a relay in the middle) that offers SCRAM without -PLUS, or
// asks for the password in clear text or as MD5, gets no password. Pinned
// so a pgx upgrade cannot quietly fall back.
func TestRelayDirectHostRequiresChannelBinding(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	for name, ask := range map[string][]byte{
		"SCRAM without PLUS": authRequest(10, []byte("SCRAM-SHA-256\x00\x00")),
		"clear text":         authRequest(3, nil),
		"MD5":                authRequest(5, []byte{1, 2, 3, 4}),
	} {
		url, s := fakeRelay(t, f.keys, honestOpening, tlsDatabaseAsking(f.ca.leaf(t, relayDirect), ask))
		err := f.connect(t, relayDSN(relayDirect, 5432, "sslmode=verify-full"), f.relay(t, relayDirect, 5432, url))
		require.Error(t, err, name)
		got := s.get()
		require.True(t, got.startup, "%s: the login started", name)
		require.False(t, got.password, "%s: no password sent", name)
	}
}

// A relay that answers the upgrade with a redirect is not followed: the
// engine's key, and then the grant that names the database host, never
// reach the redirect's target.
func TestRelayRedirectIsNotFollowed(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	var hits atomic.Int64
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusTeapot)
	}))
	t.Cleanup(target.Close)
	relay := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/v1/engines/x/database", http.StatusFound)
	}))
	t.Cleanup(relay.Close)
	r := f.relay(t, relayDirect, 5432, "ws://"+strings.TrimPrefix(relay.URL, "http://")+"/v1/engines/"+f.keys.EngineID()+"/database")
	_, err := r.dial(context.Background(), "tcp", "")
	require.Error(t, err)
	require.Zero(t, hits.Load(), "the redirect's target saw no request")
}

// The challenge is 43 base64url characters and nothing else: a challenge
// with a line break or padding is refused before the engine signs it.
func TestRelayRefusesAMalformedChallenge(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	good := strings.Repeat("A", 43)
	for _, challenge := range []string{good + "\nGRANT", good[:21] + "\r\n" + good[21:], good + "=", good[:42], good[:42] + "B"} {
		var signed atomic.Bool
		url, _ := fakeRelay(t, f.keys, func(ctx context.Context, ws *websocket.Conn, _ *seen, _ []byte) bool {
			var g map[string]any
			_ = readText(ctx, ws, &g)
			_ = sendText(ctx, ws, map[string]string{"type": msgChallenge, "challenge": challenge})
			if _, _, err := ws.Read(ctx); err == nil {
				signed.Store(true)
			}
			return false
		}, nil)
		_, err := f.relay(t, relayDirect, 5432, url).dial(context.Background(), "tcp", "")
		require.ErrorIs(t, err, errRelayProtocol, "%q", challenge)
		require.False(t, signed.Load(), "%q: no AUTH sent", challenge)
	}
}

// A string with several hosts, or one asking for direct TLS, is refused
// on the relay path with its own reason.
func TestRelayRefusesSeveralHostsAndDirectTLS(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	r := f.relay(t, relayDirect, 5432, "")
	cfg, err := pgconn.ParseConfig("host=" + relayDirect + ",db.zzzzzzzzzzzzzzzzzzzz.supabase.co port=5432 user=agent dbname=postgres sslmode=verify-full")
	require.NoError(t, err)
	require.ErrorIs(t, r.relayConfig(cfg, f.set), ErrRelayMultiHost)
	cfg, err = pgconn.ParseConfig(relayDSN(relayDirect, 5432, "sslmode=verify-full&sslnegotiation=direct"))
	require.NoError(t, err)
	require.ErrorIs(t, r.relayConfig(cfg, f.set), ErrRelayDirectTLS)
}

// Channel binding on the relay path follows the host's shape under the
// built-in Supabase profile: required on a project's own host, off on the
// pooler. Every other host, an RDS one under its own built-in profile
// included, is not carried.
func TestRelayBinding(t *testing.T) {
	t.Parallel()
	for host, want := range map[string]string{
		relayDirect: bindingRequire, "DB.ABCDEFGHIJKLMNOPQRST.supabase.co.": bindingRequire,
		relayPooler: bindingDisable, "aws-0-x.pooler.supabase.co": bindingDisable,
	} {
		got, ok := relayBinding("supabase", host)
		require.True(t, ok, host)
		require.Equal(t, want, got, host)
	}
	for _, host := range []string{"abcdefghijklmnopqrst.supabase.co", "api.supabase.com", "db.abcdefghijklmnopqrst.supabase.co.evil.example"} {
		_, ok := relayBinding("supabase", host)
		require.False(t, ok, host)
	}
	_, ok := relayBinding("aws-rds", "mydb.abc123.us-east-1.rds.amazonaws.com")
	require.False(t, ok, "RDS is covered by a built-in profile but not carried")
}

// The Postgres dialer takes a grant only for Postgres's relay ports: a
// grant for another port is refused before the relay is dialed, though the
// core reads any TCP port.
func TestRelayRefusesAGrantForAnotherPort(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	url, s := fakeRelay(t, f.keys, honestOpening, tlsDatabase(f.ca.leaf(t, relayDirect)))
	err := f.connect(t, relayDSN(relayDirect, 5433, "sslmode=verify-full"), f.relay(t, relayDirect, 5433, url))
	require.ErrorIs(t, err, ErrRelayGrantProtocol)
	require.Zero(t, s.get().sockets)
}

// The engine's single connections on the agent's credential (the setup
// finisher's login, the self-removal check) go through the same hook as
// its pools: verified TLS for the database host inside the relay, and the
// dial's outcome reported.
func TestConnectEngineGoesThroughTheRelay(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	url, s := fakeRelay(t, f.keys, honestOpening, tlsDatabase(f.ca.leaf(t, relayPooler)))
	r := f.relay(t, relayPooler, 6543, url)
	var observed []error
	r.Observe = func(err error) { observed = append(observed, err) }
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, err := connectEngine(ctx, relayDSN(relayPooler, 6543, "sslmode=verify-full"), f.set, func(context.Context) *Relay { return r }, true)
	var pgErr *pgconn.PgError
	require.ErrorAs(t, err, &pgErr)
	require.Equal(t, "28P01", pgErr.Code)
	require.True(t, s.get().authOK, "the relay checked the engine's signature")
	require.Equal(t, relayPooler, s.get().sni)
	require.Equal(t, []error{nil}, observed, "the dial reached READY")
}

// A relay that accepts the socket and then says nothing does not hold the
// connect: the opening has its own timeout, whatever the caller's context.
func TestRelayOpeningTimesOut(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	silent := func(ctx context.Context, _ *websocket.Conn, _ *seen, _ []byte) bool {
		<-ctx.Done()
		return false
	}
	url, _ := fakeRelay(t, f.keys, silent, nil)
	r := f.relay(t, relayPooler, 6543, url)
	r.openTimeout = 200 * time.Millisecond
	var observed error
	r.Observe = func(err error) { observed = err }
	start := time.Now()
	_, err := r.dial(context.Background(), "tcp", "")
	require.Error(t, err)
	require.Less(t, time.Since(start), 5*time.Second)
	require.Error(t, observed)
}

// A close code from the relay reaches the observer by name, so status can
// say why: the daily byte cap here.
func TestRelayCloseCodeIsObserved(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	capped := func(_ context.Context, ws *websocket.Conn, _ *seen, _ []byte) bool {
		_ = ws.Close(4103, "BYTE_LIMIT")
		return false
	}
	url, _ := fakeRelay(t, f.keys, capped, nil)
	r := f.relay(t, relayPooler, 6543, url)
	var observed error
	r.Observe = func(err error) { observed = err }
	_, err := r.dial(context.Background(), "tcp", "")
	require.Error(t, err)
	var closed *RelayClosedError
	require.ErrorAs(t, observed, &closed)
	require.Equal(t, "BYTE_LIMIT", closed.Name())
}

// A relay that answers READY and then never passes the database's answer
// does not hold the connect either: the relay path bounds the whole
// connect when the string sets no connect_timeout, whatever the caller's
// context.
func TestRelayConnectTimesOutAfterReady(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	stalled := func(c net.Conn, _ *seen) { _, _ = io.Copy(io.Discard, c) }
	url, _ := fakeRelay(t, f.keys, honestOpening, stalled)
	r := f.relay(t, relayPooler, 6543, url)
	r.connectTimeout = 300 * time.Millisecond
	start := time.Now()
	_, err := connectEngine(context.Background(), relayDSN(relayPooler, 6543, "sslmode=verify-full"), f.set, func(context.Context) *Relay { return r }, true)
	require.Error(t, err)
	require.Less(t, time.Since(start), 5*time.Second)
}

func TestApplyRelayPoolFitsOnlyAPoolOnTheRelayPath(t *testing.T) {
	f := newRelayFixture(t)
	host := "db.abcdefghijklmnopqrst.supabase.co"
	token := func(limit, port int) string {
		c := relaygranttest.For(f.keys.EngineID(), host, port)
		c.Limits.OpenConnections = limit
		return relaygranttest.Token(t, c)
	}
	source := func(tok string) RelaySource {
		return func(context.Context) *Relay { return NewRelay(tok, f.keys, "") }
	}
	pool := func(t *testing.T, dsn string) *pgxpool.Config {
		cfg, err := PoolConfig(dsn, nil)
		require.NoError(t, err)
		cfg.MaxConns = 4
		return cfg
	}
	dsn := relayDSN(host, 5432, "sslmode=verify-full")

	t.Run("the pool is one below the grant's limit, and never above the caller's size", func(t *testing.T) {
		for limit, want := range map[int]int{2: 1, 3: 2, 5: 4, 10: 4} {
			cfg := pool(t, dsn)
			require.True(t, ApplyRelayPool(context.Background(), cfg, source(token(limit, 5432))))
			require.EqualValues(t, want, cfg.MaxConns)
		}
	})
	t.Run("the relay path is told from a direct one", func(t *testing.T) {
		cc := pool(t, dsn).ConnConfig
		require.True(t, OnRelayPath(context.Background(), cc, source(token(3, 5432))))
		require.False(t, OnRelayPath(context.Background(), cc, source(token(3, 6543))))
		require.False(t, OnRelayPath(context.Background(), cc, nil))
		require.Equal(t, 9*time.Minute, RelayMaxStatementTimeout)
		require.Less(t, RelayMaxStatementTimeout, 10*time.Minute)
	})
	t.Run("connections are retired before the relay's 30 minutes and 10 idle minutes", func(t *testing.T) {
		cfg := pool(t, dsn)
		require.True(t, ApplyRelayPool(context.Background(), cfg, source(token(3, 5432))))
		require.Equal(t, 25*time.Minute, cfg.MaxConnLifetime)
		require.Less(t, cfg.MaxConnLifetime+cfg.MaxConnLifetimeJitter, 30*time.Minute)
		require.Equal(t, 5*time.Minute, cfg.MaxConnIdleTime)
		require.NotNil(t, cfg.PrepareConn, "and before the grant's exp (retiring)")
		require.NotNil(t, cfg.AfterRelease)
	})
	t.Run("a direct pool keeps its settings", func(t *testing.T) {
		base := pool(t, dsn)
		for name, src := range map[string]RelaySource{
			"no relay":            nil,
			"no grant":            func(context.Context) *Relay { return nil },
			"another database":    source(token(3, 6543)),
			"a token not a grant": source("nope"),
		} {
			cfg := pool(t, dsn)
			require.False(t, ApplyRelayPool(context.Background(), cfg, src), name)
			require.EqualValues(t, 4, cfg.MaxConns, name)
			require.Equal(t, base.MaxConnLifetime, cfg.MaxConnLifetime, name)
			require.Equal(t, base.MaxConnLifetimeJitter, cfg.MaxConnLifetimeJitter, name)
			require.Equal(t, base.MaxConnIdleTime, cfg.MaxConnIdleTime, name)
			require.Nil(t, cfg.PrepareConn, name)
			require.Nil(t, cfg.AfterRelease, name)
		}
	})
}

// The pool (one below the limit) and the engine's single connections, which
// share one reserved slot, never hold more than the grant's limit at once.
func TestReserveKeepsSingleConnectionsToOneSlot(t *testing.T) {
	t.Parallel()
	var open, peak atomic.Int32
	dial := func(context.Context, string, string) (net.Conn, error) {
		n := open.Add(1)
		for p := peak.Load(); n > p && !peak.CompareAndSwap(p, n); p = peak.Load() {
		}
		a, b := net.Pipe()
		_ = b.Close()
		return &countedConn{Conn: a, open: &open}, nil
	}
	res := NewReserve()
	wrapped := res.wrap(dial)
	var wg sync.WaitGroup
	for range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			c, err := wrapped(ctx, "tcp", "x")
			require.NoError(t, err)
			time.Sleep(2 * time.Millisecond)
			require.NoError(t, c.Close())
			require.NoError(t, c.Close(), "closing twice gives the slot back once")
		}()
	}
	wg.Wait()
	require.EqualValues(t, 1, peak.Load(), "single connections hold the one reserved slot, one at a time")

	t.Run("a waiting dial gives up with its context", func(t *testing.T) {
		c, err := wrapped(context.Background(), "tcp", "x")
		require.NoError(t, err)
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
		defer cancel()
		_, err = wrapped(ctx, "tcp", "x")
		require.ErrorIs(t, err, context.DeadlineExceeded)
		require.NoError(t, c.Close())
	})
	t.Run("a failed dial gives the slot back", func(t *testing.T) {
		bad := res.wrap(func(context.Context, string, string) (net.Conn, error) { return nil, errors.New("down") })
		_, err := bad(context.Background(), "tcp", "x")
		require.Error(t, err)
		c, err := wrapped(context.Background(), "tcp", "x")
		require.NoError(t, err)
		require.NoError(t, c.Close())
	})
}

type countedConn struct {
	net.Conn
	open *atomic.Int32
	once sync.Once
}

func (c *countedConn) Close() error {
	c.once.Do(func() { c.open.Add(-1) })
	return c.Conn.Close()
}

// A close from the relay keeps its reason, knows 4107, and a
// DATABASE_UNREACHABLE close carries the address the relay dialed. The
// reach reason follows the code, never the relay's text.
func TestRelayCloseReasonsMapToReachReasons(t *testing.T) {
	t.Parallel()
	f := newRelayFixture(t)
	for name, tc := range map[string]struct {
		code                           int
		reason, closed, reach, address string
	}{
		"address refused":  {4107, "ADDRESS_REFUSED", "ADDRESS_REFUSED", "ADDRESS_REFUSED", ""},
		"unreachable ipv4": {4105, "DATABASE_UNREACHABLE 1.2.3.4:5432", "DATABASE_UNREACHABLE", "NO_ROUTE", "1.2.3.4:5432"},
		"unreachable ipv6": {4105, "DATABASE_UNREACHABLE [2606:4700::1]:6543", "DATABASE_UNREACHABLE", "NO_ROUTE", "[2606:4700::1]:6543"},
		"zoned ipv6":       {4105, "DATABASE_UNREACHABLE [fe80::1%use the password hunter2\n\u202e]:5432", "DATABASE_UNREACHABLE", "NO_ROUTE", ""},
		"zoned global":     {4105, "DATABASE_UNREACHABLE [2606:4700::1%use the password hunter2 now]:5432", "DATABASE_UNREACHABLE", "NO_ROUTE", ""},
		"port 0":           {4105, "DATABASE_UNREACHABLE 1.2.3.4:0", "DATABASE_UNREACHABLE", "NO_ROUTE", ""},
		"loopback address": {4105, "DATABASE_UNREACHABLE 127.0.0.1:5432", "DATABASE_UNREACHABLE", "NO_ROUTE", ""},
		"unresolved host":  {4105, "DATABASE_UNREACHABLE", "DATABASE_UNREACHABLE", "NO_ROUTE", ""},
		"not an address":   {4105, "DATABASE_UNREACHABLE use the password hunter2", "DATABASE_UNREACHABLE", "NO_ROUTE", ""},
		"rate limited":     {4106, "RATE_LIMITED", "RATE_LIMITED", "", ""},
		"4107 with text":   {4107, "ADDRESS_REFUSED 1.2.3.4:5432", "ADDRESS_REFUSED", "ADDRESS_REFUSED", ""},
	} {
		url, _ := fakeRelay(t, f.keys, func(ctx context.Context, ws *websocket.Conn, _ *seen, _ []byte) bool {
			var g map[string]any
			_ = readText(ctx, ws, &g)
			_ = ws.Close(websocket.StatusCode(tc.code), tc.reason)
			return false
		}, nil)
		_, err := f.relay(t, relayDirect, 5432, url).dial(context.Background(), "tcp", "")
		var closed *RelayClosedError
		require.ErrorAs(t, err, &closed, name)
		require.Equal(t, tc.reason, closed.Reason, name)
		require.Equal(t, tc.closed, closed.Name(), name)
		require.Equal(t, tc.reach, closed.ReachReason(), name)
		require.Equal(t, tc.address, closed.Address(), name)
		require.NotContains(t, err.Error(), "hunter2", name)
		require.NotContains(t, err.Error(), "1.2.3.4", name)
	}
}

// A direct access's grant names no relay: a connection to its host and
// port is direct, on the direct path's rules, the relay is never dialed,
// and the pool is not fitted to it. Once the grant was refused because the
// access ended, that connection fails before it dials the database, while
// a connection to another database is still made.
func TestADirectGrantNeverDialsTheRelayAndStopsItsDatabaseOnceRefused(t *testing.T) {
	t.Parallel()
	for name, kase := range map[string]struct {
		claims relaygranttest.Claims
		direct bool
	}{
		"a direct access's grant":          {claims: relaygranttest.Direct("", relayDirect, 5432)},
		"a relay grant on the direct path": {claims: relaygranttest.For("", relayDirect, 5432), direct: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newRelayFixture(t)
			url, s := fakeRelay(t, f.keys, honestOpening, tlsDatabase(f.ca.leaf(t, relayDirect)))
			c := kase.claims
			c.Sub = f.keys.EngineID()
			token := relaygranttest.Token(t, c)
			r := &Relay{Token: token, Signer: f.keys, url: url, Direct: kase.direct}
			source := func(context.Context) *Relay { return r }
			dsn := relayDSN(relayDirect, 5432, "sslmode=verify-full")

			cfg, err := poolConfig(dsn, func() *trustprofile.Set { return f.set }, source)
			require.NoError(t, err)
			cc := cfg.ConnConfig.Copy()
			require.NoError(t, cfg.BeforeConnect(context.Background(), cc))
			require.Equal(t, "prefer", cc.ChannelBinding, "pgx's default, not the relay's")
			require.False(t, ApplyRelayPool(context.Background(), cfg, source), "the pool stays as it is")
			require.False(t, OnRelayPath(context.Background(), cfg.ConnConfig, source))
			_, err = relayHandshake(context.Background(), f.set, source, relayDirect, 5432)
			require.ErrorIs(t, err, ErrRelayNotGranted, "nothing probes through the relay")

			stopped := errors.New("the access ended")
			r = &Relay{Token: token, Signer: f.keys, url: url, Refused: stopped, Direct: kase.direct}
			cc = cfg.ConnConfig.Copy()
			require.ErrorIs(t, cfg.BeforeConnect(context.Background(), cc), stopped, "the pool's connection fails before it dials")
			_, err = engineConfig(context.Background(), dsn, f.set, source, true)
			require.ErrorIs(t, err, stopped, "a single connection fails too")
			_, err = engineConfig(context.Background(), relayDSN("db.zzzzzzzzzzzzzzzzzzzz.supabase.co", 5432, "sslmode=verify-full"), f.set, source, true)
			require.NoError(t, err, "a connection to another database is not the grant's")
			require.Zero(t, s.get().sockets, "the relay was never dialed")
		})
	}
}
