package handoff

import (
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
	"github.com/basaltdbhq/basaltdb/pkg/trustprofile"
)

// probeQuiet is how long a probe that sent a wrong password stands in for
// every further probe of the same address. Supabase bans an address for 30
// minutes after two wrong passwords in a row, so a second probe inside that
// time sends none.
const probeQuiet = 30 * time.Minute

// ProbeGuard remembers the probes whose login the server refused, so the
// next probe of the same address and user answers with that result instead
// of a second wrong password. The zero value is not usable: make one with
// NewProbeGuard. A nil *ProbeGuard remembers nothing and never limits.
//
// Only a probe that reached a server's password check is remembered: a
// probe that failed before it (no route, no TLS, a certificate that does
// not verify) sent no password and is always run again.
type ProbeGuard struct {
	mu   sync.Mutex
	last map[string]guarded
}

type guarded struct {
	at     time.Time
	probed Probed
}

// NewProbeGuard is an empty ProbeGuard.
func NewProbeGuard() *ProbeGuard { return &ProbeGuard{last: map[string]guarded{}} }

// guardKey names what a probe checked: the address it connected to, the
// host name kept for TLS, the database, the login user, and the pin it
// verified with (another pin is another check).
func guardKey(a setupcode.Address, ip netip.Addr, user string, pin Pin) string {
	pinned := ""
	if pin.Top != nil {
		pinned = trustprofile.DERSHA256(pin.Top)
	}
	return ip.String() + "|" + a.Host + ":" + strconv.Itoa(a.Port) + "|" + a.Database + "|" + user + "|" + pinned
}

// recent is the result of a probe of key that sent a wrong password less
// than probeQuiet before now.
func (g *ProbeGuard) recent(key string, now time.Time) (Probed, bool) {
	if g == nil {
		return Probed{}, false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	e, ok := g.last[key]
	if !ok || now.Sub(e.at) >= probeQuiet {
		delete(g.last, key)
		return Probed{}, false
	}
	return e.probed, true
}

// remember records that a probe of key sent a wrong password at now.
func (g *ProbeGuard) remember(key string, now time.Time, probed Probed) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.last[key] = guarded{at: now, probed: probed}
}
