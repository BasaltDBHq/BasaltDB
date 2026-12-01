package pgdial

import (
	"context"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5/pgconn"

	"github.com/basaltdbhq/basaltdb/internal/lib/pgtls"
	"github.com/basaltdbhq/basaltdb/pkg/trustprofile"
)

// ErrRelayNotGranted: the agent has no relay grant for the host and port
// asked for, so nothing goes through the relay.
var ErrRelayNotGranted = errors.New("pgdial: the agent has no database relay grant for this database")

// relayProbeTimeout bounds a whole reach probe through the relay: the
// socket's opening, the SSLRequest and the TLS handshake.
const relayProbeTimeout = 30 * time.Second

// The SSLRequest: its length and code, and the answer of a server that
// goes on in TLS.
const (
	sslRequestLen  = 8
	sslRequestCode = 80877103
	sslAccepted    = 'S'
)

// RelayHandshake is the reach probe through the agent's database relay
// (CONTRACT.md, Database relay, Probing and the first login): one socket,
// the SSLRequest and a TLS handshake that verifies host's certificate on
// the relay path's own rules (relayConfig: the built-in profile's roots
// alone, the server name host), then the socket is closed. It sends no
// startup message, no user and no password, so no database can count it
// as a failed login. It reports whether the connection uses channel
// binding, which the profile decides from the host's shape.
//
// ErrRelayNotGranted when relay has no grant for host and port; the
// relay path's refusals (ErrRelayHost and the rest) as relayConfig gives
// them; pgtls.ErrNoTLS for a server that answers the SSLRequest with no;
// a *RelayClosedError for a close code; a TLS error for a certificate that
// does not verify.
func RelayHandshake(ctx context.Context, relay RelaySource, host string, port int) (channelBinding bool, err error) {
	return relayHandshake(ctx, Trust(), relay, host, port)
}

func relayHandshake(ctx context.Context, set *trustprofile.Set, relay RelaySource, host string, port int) (bool, error) {
	// No user and no password reach the database, so the config names a
	// placeholder user and no password file: nothing on this machine is
	// read for a login that never happens.
	u := url.URL{Scheme: "postgres", User: url.User("relay_probe"), Host: net.JoinHostPort(host, strconv.Itoa(port)), RawQuery: "sslmode=verify-full&passfile="}
	cfg, err := pgconn.ParseConfig(u.String())
	if err != nil {
		return false, fmt.Errorf("pgdial: %w", err)
	}
	rl, err := route(ctx, cfg, set, relay)
	switch {
	case err != nil:
		return false, err
	case rl == nil:
		return false, ErrRelayNotGranted
	}
	dial := cfg.DialFunc
	if rl.Reserve != nil {
		// The probe holds a connection of the grant while it runs, as the
		// engine's other single connections do.
		dial = rl.Reserve.wrap(dial)
	}
	ctx, cancel := context.WithTimeout(ctx, relayProbeTimeout)
	defer cancel()
	conn, err := dial(ctx, "tcp", u.Host)
	if err != nil {
		return false, err
	}
	defer func() { _ = conn.Close() }()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if err := sslRequest(conn); err != nil {
		return false, err
	}
	tc := tls.Client(conn, cfg.TLSConfig)
	if err := tc.HandshakeContext(ctx); err != nil {
		return false, err
	}
	return cfg.ChannelBinding == bindingRequire, nil
}

// sslRequest sends Postgres's SSLRequest on conn and reads the answer:
// pgtls.ErrNoTLS unless the server goes on in TLS.
func sslRequest(conn net.Conn) error {
	var req [sslRequestLen]byte
	binary.BigEndian.PutUint32(req[:4], sslRequestLen)
	binary.BigEndian.PutUint32(req[4:], sslRequestCode)
	if _, err := conn.Write(req[:]); err != nil {
		return err
	}
	var answer [1]byte
	if _, err := io.ReadFull(conn, answer[:]); err != nil {
		return err
	}
	if answer[0] != sslAccepted {
		return pgtls.ErrNoTLS
	}
	return nil
}
