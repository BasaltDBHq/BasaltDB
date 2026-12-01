package handoff

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
	"github.com/basaltdbhq/basaltdb/internal/lib/pgtls"
)

// The reach probe on the relay path (CONTRACT.md, Database relay, Probing
// and the first login): the TLS handshake alone, never a login.

// relayPending is a connect-only setup for grantAddr on a web-only
// network, with a relay grant, probed by prober.
func relayPending(t *testing.T, prober *fakeProber, trustRoot string) (*Pending, *fakeFiles) {
	t.Helper()
	c := &clock{now: fixtureMade.Add(time.Minute)}
	f := newGrantsFixture(t, "", nil)
	s := fixtureSetup()
	s.Network = setupcode.NetworkWebOnly
	files := &fakeFiles{setup: &s, secret: "the-real-password"}
	p, err := New(Options{
		Agent: "lead_bot", Setup: s, Prober: prober, Files: files,
		Collector: &fakeCollector{addr: grantAddr, relayGrant: grantToken(t, c.Now()), trustRoot: trustRoot},
		Changed:   func() {}, Log: slog.New(slog.DiscardHandler), Now: c.Now,
		Path:   &PathChooser{Check: func(context.Context, string) bool { return true }, Now: c.Now},
		Grants: f.g,
	})
	require.NoError(t, err)
	return p, files
}

// With a grant, the SET_UP address is probed through the relay only: no
// resolve, no login (ProbeAt), no pin read for a certificate authority
// trusted on the page. The person then confirms as on the direct path, and
// the credential takes channel binding from the relay probe.
func TestRelayPathProbesWithoutALogin(t *testing.T) {
	t.Parallel()
	prober := &fakeProber{}
	p, files := relayPending(t, prober, strings.Repeat("a", 64))
	p.Step(context.Background())
	require.Equal(t, PhaseConfirm, p.State().Phase)
	require.Equal(t, 1, prober.relayProbes)
	require.Zero(t, prober.probes, "no login bound to fail")
	require.Empty(t, prober.users)
	require.Empty(t, prober.approved, "no pin on the relay path")
	_, err := p.Confirm(context.Background(), fixtureID, grantAddr, true)
	require.NoError(t, err)
	require.Contains(t, files.credential, "channel_binding=require")
}

// A relay that could not reach the database during the probe is its own
// problem, naming the likely ban and the address the relay dialed,
// not DATABASE_UNREACHABLE_FROM_BOT, whose fix (another connection string)
// does not apply.
func TestRelayPathBanIsItsOwnProblem(t *testing.T) {
	t.Parallel()
	p, _ := relayPending(t, &fakeProber{err: &RelayDatabaseError{Address: "203.0.113.7:5432"}}, "")
	p.Step(context.Background())
	st := p.State()
	require.Equal(t, PhaseWaiting, st.Phase)
	require.Equal(t, ProblemRelayDatabaseUnreachable, st.Problem)
	require.Equal(t, "203.0.113.7:5432", st.RelayDialed)
	ps := guidance.Problems{Cmds: guidance.NewCommands("bot", "", "/etc/basalt/engine.json", "linux", guidance.ServiceManager{
		StartCommand: func(string) string { return "basalt start" }, RestartArgs: func(string) []string { return []string{"restart"} },
	})}
	ConnectOnlyProblems(st, &ps, fixtureMade)
	list, err := ps.Sorted()
	require.NoError(t, err)
	var got *guidance.Problem
	for i := range list {
		if list[i].Code == ProblemRelayDatabaseUnreachable {
			got = &list[i]
		}
	}
	require.NotNil(t, got, "%v", codes(list))
	require.Contains(t, got.Message, "203.0.113.7:5432")
	require.Contains(t, got.Message, "30 minutes")
	require.Contains(t, got.PersonMessage, "203.0.113.7:5432")
}

// A probe the relay itself did not carry (down, rate limited, a grant
// refused) says nothing of the database: the setup keeps waiting with no
// problem, not DATABASE_UNREACHABLE_FROM_BOT, and the next probe waits a
// minute instead of 15 seconds.
func TestRelaySideFailureKeepsWaiting(t *testing.T) {
	t.Parallel()
	prober := &fakeProber{err: &RelayUnavailableError{Err: errors.New("RATE_LIMITED")}}
	p, _ := relayPending(t, prober, "")
	p.Step(context.Background())
	st := p.State()
	require.Equal(t, PhaseWaiting, st.Phase)
	require.Empty(t, st.Problem)
	require.Equal(t, 1, prober.relayProbes)
	p.Step(context.Background())
	require.Equal(t, 1, prober.relayProbes, "no second probe within relayRetry")
}

// ProbeRelay maps what the relay probe found to the probe's own answers:
// ADDRESS_INVALID for a host the relay path does not carry, the relay's
// unreachable close as it is, TLS_NOT_VERIFIED for a certificate or a
// plain-text answer, and anything else a failure on the relay's side.
func TestProbeRelayAnswers(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		err    error
		reason string
		is     error
		relay  bool
	}{
		"not carried":       {err: setupcode.ErrAddressInvalid, is: setupcode.ErrAddressInvalid},
		"no tls":            {err: pgtls.ErrNoTLS, reason: ReasonTLSNotVerified},
		"bad certificate":   {err: &tls.CertificateVerificationError{Err: x509.UnknownAuthorityError{}}, reason: ReasonTLSNotVerified},
		"timeout":           {err: context.DeadlineExceeded, relay: true},
		"relay down":        {err: errors.New("the database relay does not answer"), relay: true},
		"relay unreachable": {err: &RelayDatabaseError{Address: "203.0.113.7:5432"}},
	} {
		var host string
		var port int
		p := Prober{Relay: func(_ context.Context, h string, pt int) (bool, error) { host, port = h, pt; return false, tc.err }}
		_, err := p.ProbeRelay(context.Background(), grantAddr)
		require.Error(t, err, name)
		require.Equal(t, grantHost, host, name)
		require.Equal(t, grantPort, port, name)
		var (
			re *ReachError
			ru *RelayUnavailableError
		)
		switch {
		case tc.is != nil:
			require.ErrorIs(t, err, tc.is, name)
		case tc.reason != "":
			require.ErrorAs(t, err, &re, name)
			require.Equal(t, tc.reason, re.Reason, name)
		case tc.relay:
			require.ErrorAs(t, err, &ru, name)
			require.ErrorIs(t, err, tc.err, name)
		default:
			var rd *RelayDatabaseError
			require.ErrorAs(t, err, &rd, name)
			require.Equal(t, "203.0.113.7:5432", rd.Address)
		}
	}
	p := Prober{Relay: func(context.Context, string, int) (bool, error) { return true, nil }}
	got, err := p.ProbeRelay(context.Background(), grantAddr)
	require.NoError(t, err)
	require.True(t, got.ChannelBinding)
	_, err = Prober{}.ProbeRelay(context.Background(), grantAddr)
	require.Error(t, err, "no relay probe")
	_, err = p.ProbeRelay(context.Background(), setupcode.Address{Host: "db.example.com", Port: 0, Database: "postgres"})
	require.ErrorIs(t, err, setupcode.ErrAddressInvalid, "the shape rules first")
}
