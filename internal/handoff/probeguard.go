package handoff

import (
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
)

// probeQuiet is how long a probe that sent a wrong password stands in for
// every further probe of the same address. Supabase bans an address for 30
// minutes after two wrong passwords in a row, so a second probe inside that
// time sends none.
const probeQuiet = 30 * time.Minute

// ProbeGuard remembers the probes whose login the server refused, in memory
// for one engine process (a restart forgets them), so the next probe of the
// same host and port, and Supabase project, answers with that result instead
// of a second wrong password. The zero value is not usable: make one with
// NewProbeGuard. A nil *ProbeGuard remembers nothing and never limits.
//
// Only a probe that reached a server's password check is remembered: a
// probe that failed before it (no route, no TLS, a certificate that does
// not verify) sent no password and is always run again.
//
// The check (recent) and the record (remember) are two calls: they rely on
// the one-probe-at-a-time step of the pending collector (stepMu) to keep a
// second probe from slipping between them.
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

// guardKey names what a host bans on: the host name and port, and the
// Supabase project the login names (the pooler user is <role>.<ref>), in
// lowercase. Not the resolved address (a pooler name answers with several,
// in turn), the database, the user's role or the pin: none of them changes
// a ban, so two agents on one project share one remembered probe.
func guardKey(a setupcode.Address) string {
	return strings.ToLower(a.Host) + ":" + strconv.Itoa(a.Port) + "|" + strings.ToLower(a.SupabaseRef)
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
	for k, e := range g.last {
		if now.Sub(e.at) >= probeQuiet {
			delete(g.last, k)
		}
	}
	g.last[key] = guarded{at: now, probed: probed}
}
