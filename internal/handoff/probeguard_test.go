package handoff

import (
	"context"
	"crypto/x509"
	"errors"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
	"github.com/basaltdbhq/basaltdb/pkg/trustprofile"
)

// loginServer is a Prober.Login that answers like a database and counts the
// logins that reached a password check, which is what a server's fail2ban
// counts.
type loginServer struct {
	mu sync.Mutex
	// answer is the error a login with channel binding gets, and without.
	binding, plain error
	// checked counts the logins whose answer came from a password check
	// (any SQLSTATE of class 28).
	checked int
	dsns    []string
}

func (s *loginServer) login(_ context.Context, dsn string, _ *trustprofile.Set, _ string, _ func(context.Context, string, string) (net.Conn, error), _ *x509.CertPool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.dsns = append(s.dsns, dsn)
	err := s.plain
	if strings.Contains(dsn, "channel_binding=require") {
		err = s.binding
	}
	var pg *pgconn.PgError
	if errors.As(err, &pg) && strings.HasPrefix(pg.Code, "28") {
		s.checked++
	}
	return err
}

var (
	errWrongPassword = &pgconn.PgError{Code: "28P01"}
	errNoRole        = &pgconn.PgError{Code: "28000"}
	errNoBinding     = errors.New("channel binding is required, but the server did not provide it")
)

func newProber(s *loginServer, guard *ProbeGuard, now *time.Time) Prober {
	return Prober{Login: s.login, Guard: guard, Now: func() time.Time { return *now }}
}

var probeIP = netip.MustParseAddr("203.0.113.7")

// A probe sends one wrong password when the server supports channel
// binding, and one when it does not: the login that fails before any
// password check is not counted.
func TestProbeSendsOneWrongPassword(t *testing.T) {
	t.Parallel()
	now := time.Now()
	for name, tc := range map[string]struct {
		s       *loginServer
		binding bool
	}{
		"binding works":              {&loginServer{binding: errWrongPassword, plain: errWrongPassword}, true},
		"no binding offered":         {&loginServer{binding: errNoBinding, plain: errWrongPassword}, false},
		"login refused for the role": {&loginServer{binding: errNoRole, plain: errNoRole}, false},
	} {
		got, err := newProber(tc.s, nil, &now).ProbeAt(context.Background(), db, probeIP, fixtureRole, Pin{})
		require.NoError(t, err, name)
		require.Equal(t, tc.binding, got.ChannelBinding, name)
		require.Equal(t, 1, tc.s.checked, name)
	}
}

// Two probes in a row never send two wrong passwords back to back: the
// second answers with the first one's result until probeQuiet has passed.
func TestTwoProbesInARowSendOneWrongPassword(t *testing.T) {
	t.Parallel()
	now := time.Now()
	s := &loginServer{binding: errWrongPassword, plain: errWrongPassword}
	p := newProber(s, NewProbeGuard(), &now)
	first, err := p.ProbeAt(context.Background(), db, probeIP, fixtureRole, Pin{})
	require.NoError(t, err)
	now = now.Add(5 * time.Minute)
	second, err := p.ProbeAt(context.Background(), db, probeIP, fixtureRole, Pin{})
	require.NoError(t, err)
	require.Equal(t, first, second)
	require.Equal(t, 1, s.checked)

	// Another port is its own check.
	other := db
	other.Port = 6543
	_, err = p.ProbeAt(context.Background(), other, probeIP, fixtureRole, Pin{})
	require.NoError(t, err)
	require.Equal(t, 2, s.checked)

	// After the ban window the address is probed again.
	now = now.Add(probeQuiet)
	_, err = p.ProbeAt(context.Background(), db, probeIP, fixtureRole, Pin{})
	require.NoError(t, err)
	require.Equal(t, 3, s.checked)
}

// A probe that failed before a password check sent none, so the next one
// runs in full.
func TestProbeThatSentNoPasswordIsNotRemembered(t *testing.T) {
	t.Parallel()
	now := time.Now()
	s := &loginServer{binding: errors.New("connection refused"), plain: errors.New("connection refused")}
	p := newProber(s, NewProbeGuard(), &now)
	for range 2 {
		_, err := p.ProbeAt(context.Background(), db, probeIP, fixtureRole, Pin{})
		require.Error(t, err)
	}
	require.Equal(t, 0, s.checked)
	require.NotEmpty(t, s.dsns)
}

// A host that answers with another address on the next probe is the same
// host to a ban: the second probe sends nothing. Two agents on one Supabase
// project, which differ in database and role, send one wrong password in
// all; another project on the same pooler is its own check.
func TestGuardKeysOnHostAndProjectNotAddress(t *testing.T) {
	t.Parallel()
	now := time.Now()
	s := &loginServer{binding: errWrongPassword, plain: errWrongPassword}
	p := newProber(s, NewProbeGuard(), &now)
	probe := func(a setupcode.Address, ip, user string) {
		t.Helper()
		_, err := p.ProbeAt(context.Background(), a, netip.MustParseAddr(ip), user, Pin{})
		require.NoError(t, err)
	}
	pooler := setupcode.Address{Host: "aws-0-eu-central-1.pooler.supabase.com", Port: 5432, Database: "postgres", SupabaseRef: "abcdefghijklmnopqrst"}
	probe(pooler, "203.0.113.7", "bot_a.abcdefghijklmnopqrst")
	probe(pooler, "203.0.113.9", "bot_a.abcdefghijklmnopqrst")
	other := pooler
	other.Database = "other"
	probe(other, "203.0.113.10", "bot_b.abcdefghijklmnopqrst")
	require.Equal(t, 1, s.checked)

	another := pooler
	another.SupabaseRef = "tsrqponmlkjihgfedcba"
	probe(another, "203.0.113.7", "bot_a.tsrqponmlkjihgfedcba")
	require.Equal(t, 2, s.checked)
}

// Expired entries are dropped when another probe is remembered.
func TestGuardSweepsExpiredEntries(t *testing.T) {
	t.Parallel()
	g := NewProbeGuard()
	now := time.Now()
	g.remember("a", now, Probed{})
	g.remember("b", now.Add(probeQuiet), Probed{})
	require.Len(t, g.last, 1)
}
