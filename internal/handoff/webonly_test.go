package handoff

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
)

func resolve(m map[string]string) resolverFunc {
	return func(host string) ([]netip.Addr, error) {
		ip, ok := m[host]
		if !ok {
			return nil, errors.New("no such host")
		}
		return []netip.Addr{netip.MustParseAddr(ip)}, nil
	}
}

func httpsOK(context.Context, string) bool   { return true }
func httpsDown(context.Context, string) bool { return false }

// A web-only network answers every name from 198.18.0.0/15; a real private
// address and a normal network do not make one.
func TestWebOnlyCheck(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	cases := map[string]struct {
		dns   map[string]string
		https HTTPSReach
		host  string
		want  bool
	}{
		"web-only":                             {map[string]string{"db.example.com": "198.18.0.1", relayControlHost(): "198.18.0.1"}, httpsOK, "db.example.com", true},
		"web-only, no database host yet":       {map[string]string{relayControlHost(): "198.18.0.1"}, httpsOK, "", true},
		"real private address":                 {map[string]string{"db.example.com": "10.0.0.5", relayControlHost(): "203.0.113.9"}, httpsOK, "db.example.com", false},
		"normal network":                       {map[string]string{"db.example.com": "203.0.113.7", relayControlHost(): "203.0.113.9"}, httpsOK, "db.example.com", false},
		"private database on a normal network": {map[string]string{"db.example.com": "198.18.0.1", relayControlHost(): "203.0.113.9"}, httpsOK, "db.example.com", false},
		"https does not work":                  {map[string]string{"db.example.com": "198.18.0.1", relayControlHost(): "198.18.0.1"}, httpsDown, "db.example.com", false},
		"an IP literal proves nothing":         {map[string]string{relayControlHost(): "198.18.0.1"}, httpsOK, "198.18.0.1", false},
		"control name does not resolve":        {map[string]string{"db.example.com": "198.18.0.1"}, httpsOK, "db.example.com", false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			w := WebOnly{Resolver: resolve(c.dns), HTTPS: c.https}
			require.Equal(t, c.want, w.Check(ctx, c.host))
		})
	}
}

// The probe tells a web-only network from a refused address by its reason.
func TestResolveReportsWebOnly(t *testing.T) {
	t.Parallel()
	db := setupcode.Address{Host: "db.example.com", Port: 5432, Database: "app"}
	reason := func(dns map[string]string) (string, error) {
		r := resolve(dns)
		p := Prober{Resolver: r, WebOnly: &WebOnly{Resolver: r, HTTPS: httpsOK}}
		_, err := p.Resolve(context.Background(), db)
		got, ok := ReachOf(err)
		require.True(t, ok)
		return got.Reason, err
	}
	got, err := reason(map[string]string{"db.example.com": "198.18.0.1", relayControlHost(): "198.18.0.1"})
	require.Equal(t, ReasonWebOnlyNetwork, got)
	require.ErrorIs(t, err, ErrUnreachable)
	require.NotErrorIs(t, err, setupcode.ErrAddressInvalid)

	got, err = reason(map[string]string{"db.example.com": "10.0.0.5", relayControlHost(): "203.0.113.9"})
	require.Equal(t, ReasonAddressRefused, got)
	require.ErrorIs(t, err, setupcode.ErrAddressInvalid)
}

// The relay is chosen only for a WEB_ONLY code with a grant while the
// network is still web-only; the choice is remembered for a few minutes.
func TestPathChooser(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	now := time.Date(2026, 11, 30, 12, 0, 0, 0, time.UTC)
	webOnly := true
	calls := 0
	c := &PathChooser{Check: func(context.Context, string) bool { calls++; return webOnly }, Now: func() time.Time { return now }}

	require.Equal(t, PathDirect, c.Choose(ctx, "db.example.com", false, true), "a code without the flag")
	require.Equal(t, PathDirect, c.Choose(ctx, "db.example.com", true, false), "no grant")
	require.Zero(t, calls)
	require.False(t, c.Relay())

	require.Equal(t, PathRelay, c.Choose(ctx, "db.example.com", true, true))
	require.True(t, c.Relay())
	webOnly = false
	now = now.Add(time.Minute)
	require.Equal(t, PathRelay, c.Choose(ctx, "db.example.com", true, true), "remembered")
	require.Equal(t, 1, calls)

	now = now.Add(pathMemo)
	require.False(t, c.Relay(), "the memory runs out")
	require.Equal(t, PathDirect, c.Choose(ctx, "db.example.com", true, true), "no longer web-only: direct, the grant ignored")
	require.False(t, c.Relay())
	require.Equal(t, 2, calls)

	var none *PathChooser
	require.Equal(t, PathDirect, none.Choose(ctx, "db.example.com", true, true))
	require.False(t, none.Relay())
}

// Decide tells a network that changed from a check that failed: only a
// database host that resolves outside the fake range is not web-only, and
// a lookup or HTTPS failure cannot tell.
func TestWebOnlyDecide(t *testing.T) {
	t.Parallel()
	httpsDown := func(context.Context, string) bool { return false }
	for name, c := range map[string]struct {
		dns         map[string]string
		https       func(context.Context, string) bool
		webOnly, ok bool
	}{
		"web-only":                 {map[string]string{"db.example.com": "198.18.0.1", relayControlHost(): "198.18.0.1"}, httpsOK, true, true},
		"no longer web-only":       {map[string]string{"db.example.com": "203.0.113.7", relayControlHost(): "203.0.113.9"}, httpsOK, false, true},
		"the lookup fails":         {map[string]string{relayControlHost(): "198.18.0.1"}, httpsOK, false, false},
		"HTTPS to the relay fails": {map[string]string{"db.example.com": "198.18.0.1", relayControlHost(): "198.18.0.1"}, httpsDown, false, false},
		"the control name is gone": {map[string]string{"db.example.com": "198.18.0.1"}, httpsOK, false, false},
	} {
		w := WebOnly{Resolver: resolve(c.dns), HTTPS: c.https}
		webOnly, ok := w.Decide(context.Background(), "db.example.com")
		require.Equal(t, c.webOnly, webOnly, name)
		require.Equal(t, c.ok, ok, name)
	}
}
