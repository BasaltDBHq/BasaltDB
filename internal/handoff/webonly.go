package handoff

import (
	"context"
	"net/netip"
	"sync"
	"time"
)

// RelayHosts are the database relay's regional hosts, the only ones the
// engine dials (CONTRACT.md, Database relay, Connection).
var RelayHosts = []string{"db-relay-us.basaltvault.app", "db-relay-eu.basaltvault.app", "db-relay-sea.basaltvault.app"}

// RelayControlHost is the control name of the web-only check: the relay's
// default region. It cannot be a database, so a network that answers it
// with a fake address answers every name that way, and HTTPS to it goes
// through the real proxy.
const RelayControlHost = "db-relay-us.basaltvault.app"

// fakeIPs is the range a web-only network answers every name with
// (198.18.0.0/15, benchmarking).
var fakeIPs = netip.MustParsePrefix("198.18.0.0/15")

// HTTPSReach tells whether an HTTPS request to host gets any answer.
type HTTPSReach func(ctx context.Context, host string) bool

// WebOnly is the check for a web-only network, the same test for the
// engine and for basalt init --remote: the database host resolves into
// 198.18.0.0/15, a control name that cannot be a database resolves into it
// too, and HTTPS to the control name works. It sends nothing through the
// relay.
type WebOnly struct {
	Resolver Resolver
	// HTTPS is the HTTPS reach of the control name (handoffnet.HTTPSHead
	// outside tests); it is required: nil finds no web-only network.
	HTTPS HTTPSReach
	// Control is the control name; empty is RelayControlHost.
	Control string
}

// Check reports whether the network is web-only for dbHost. An empty dbHost
// (basalt init --remote, before any database host is known) leaves the
// database host out: only the control name and the HTTPS check apply. An IP
// literal as dbHost never matches, since no name was resolved.
func (w WebOnly) Check(ctx context.Context, dbHost string) bool {
	if w.Resolver == nil {
		return false
	}
	if dbHost != "" && !w.fake(ctx, dbHost) {
		return false
	}
	control := w.Control
	if control == "" {
		control = RelayControlHost
	}
	if !w.fake(ctx, control) {
		return false
	}
	return w.HTTPS != nil && w.HTTPS(ctx, control)
}

// fake reports whether host is a name that resolves, and only into
// 198.18.0.0/15.
func (w WebOnly) fake(ctx context.Context, host string) bool {
	if _, err := netip.ParseAddr(host); err == nil {
		return false
	}
	addrs, err := w.Resolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addrs) == 0 {
		return false
	}
	for _, a := range addrs {
		if !fakeIPs.Contains(a.Unmap()) {
			return false
		}
	}
	return true
}

// The paths a connect-only setup's database is reached by.
const (
	PathDirect = "DIRECT"
	PathRelay  = "RELAY"
)

// pathMemo is how long a choice of path is remembered in memory.
const pathMemo = 5 * time.Minute

// PathChooser decides, at collect, how the engine reaches the database: the
// relay only for a code marked WEB_ONLY, with a grant, while the engine's
// own check still finds a web-only network; otherwise the direct path, and
// any grant is ignored (CONTRACT.md, Setup, Web-only networks, Direct
// first). The choice is remembered in memory for a few minutes.
type PathChooser struct {
	Check func(ctx context.Context, host string) bool
	Now   func() time.Time

	mu   sync.Mutex
	at   time.Time
	host string
	path string
}

// Choose is the path for host. codeWebOnly is the setup code's network
// flag and granted whether the collect brought a relay grant.
func (c *PathChooser) Choose(ctx context.Context, host string, codeWebOnly, granted bool) string {
	if c == nil {
		return PathDirect
	}
	if c.Check == nil || !codeWebOnly || !granted {
		c.mu.Lock()
		c.path = ""
		c.mu.Unlock()
		return PathDirect
	}
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.path != "" && c.host == host && now.Sub(c.at) < pathMemo {
		return c.path
	}
	path := PathDirect
	if c.Check(ctx, host) {
		path = PathRelay
	}
	c.at, c.host, c.path = now, host, path
	return path
}

// Relay reports whether the remembered choice is the relay.
func (c *PathChooser) Relay() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	now := time.Now()
	if c.Now != nil {
		now = c.Now()
	}
	return c.path == PathRelay && now.Sub(c.at) < pathMemo
}
