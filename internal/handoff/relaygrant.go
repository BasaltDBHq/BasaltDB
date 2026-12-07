package handoff

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/basaltdbhq/basaltdb/internal/core/connecthandoff"
	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
)

// GrantFile keeps one agent's database relay grant, as the connect
// service issued it (CONTRACT.md, Database relay, The grant):
// <stateDir>/<agent>.relay-grant.json, 0600 and written atomically
// (handofffiles.GrantFile). Beside the grant it keeps refused, the renewal
// refusal that ended the access (RefusedRevoked or RefusedAccountDeleted),
// so a restart keeps the agent stopped without asking again; and with no
// grant, the database of a grant the connect service no longer accepted,
// so a restart keeps ACCESS_UNLINKED (CONTRACT.md, Accounts on the connect
// service, A grant for a direct access).
type GrantFile interface {
	// Load is what the file keeps, empty when there is none.
	Load() (relaygrant.Stored, error)
	// Save replaces the file with s.
	Save(s relaygrant.Stored) error
	// Remove deletes the file; a missing one is not an error.
	Remove() error
}

// GrantRenewer renews a grant with the connect service (CONTRACT.md,
// Accounts on the connect service, Renewing a relay grant): *Client. It
// sends the current token, signed afresh with the engine's key, and names
// no database: the access is the grant's signed accessId. It returns the
// new token, or one of the renewal
// refusals (ErrGrantRevoked, ErrGrantPlan, ErrAccountDeleted,
// ErrGrantTooOld, ErrGrantInvalid). Any other error (ErrUnavailable,
// ErrClockSkew, RATE_LIMITED, a service that did not answer) leaves the
// grant: the engine keeps it and tries again later.
type GrantRenewer interface {
	Renew(ctx context.Context, token string) (string, error)
}

// The renewal refusals: the connect service issues no new grant. The same
// values are the account refusals of a web-only setup's collect, with
// ErrDatabaseLimit and ErrAccessOtherAccount.
var (
	ErrGrantRevoked   = connecthandoff.ErrRelayRevoked
	ErrGrantPlan      = connecthandoff.ErrRelayPlan
	ErrAccountDeleted = connecthandoff.ErrRelayAccountDeleted
	// ErrGrantTooOld: the grant expired more than grantRenewWindow ago;
	// the engine does not ask, the person approves again.
	ErrGrantTooOld = connecthandoff.ErrRelayGrantTooOld
	// ErrGrantInvalid: the connect service does not accept the grant.
	ErrGrantInvalid = connecthandoff.ErrRelayGrantInvalid
	// ErrDatabaseLimit: at collect, the account uses the relay for as many
	// databases as its limits allow (RELAY_PLAN_LIMIT).
	ErrDatabaseLimit = connecthandoff.ErrRelayDatabaseLimit
	// ErrAccessOtherAccount: at collect, the access is active under another
	// BasaltVault account (RELAY_GRANT_REVOKED).
	ErrAccessOtherAccount = connecthandoff.ErrRelayOtherAccount
)

// renewalRefused reports whether err is a renewal refusal: renewing stops
// until a new grant is stored.
func renewalRefused(err error) bool {
	return errors.Is(err, ErrGrantRevoked) || errors.Is(err, ErrGrantPlan) || errors.Is(err, ErrAccountDeleted) ||
		errors.Is(err, ErrGrantTooOld) || errors.Is(err, ErrGrantInvalid)
}

// ErrGrantNotOurs is a grant the engine refuses before it stores it: not a
// grant in the contract's form, for another engine, or for another host or
// port than the address it collected, or a renewal for another access id
// (CONTRACT.md, Database relay, The invariant, 5).
var ErrGrantNotOurs = errors.New("the database relay grant does not match this engine and the collected address")

// The status problems of the relay path (CONTRACT.md, Database relay,
// Failures).
const (
	ProblemDatabaseUnreachable = "DATABASE_UNREACHABLE"
	// ProblemRelayGrantRevoked: the relay was turned off for the database,
	// the account was deleted, or the grant ran out more than 7 days ago;
	// the person approves again on a new link.
	ProblemRelayGrantRevoked = "RELAY_GRANT_REVOKED"
	// ProblemRelayPlanLimit: the account's alpha limits allow fewer databases.
	ProblemRelayPlanLimit = "RELAY_PLAN_LIMIT"
	// ProblemRelayByteLimit: the account's daily byte cap is reached.
	ProblemRelayByteLimit = "RELAY_BYTE_LIMIT"
	// ProblemRelayDatabaseUnreachable: the relay answers but could not reach
	// the database (close code DATABASE_UNREACHABLE): the database is down,
	// or its host banned the relay's shared address.
	ProblemRelayDatabaseUnreachable = "RELAY_DATABASE_UNREACHABLE"
)

// The relay's close names the engine tells the person about (CONTRACT.md,
// Database relay, Close codes).
const (
	RelayCloseGrantExpired = "GRANT_EXPIRED"
	RelayCloseByteLimit    = "BYTE_LIMIT"
	RelayCloseUnreachable  = "DATABASE_UNREACHABLE"
	RelayCloseRateLimited  = "RATE_LIMITED"
)

// The states of status.relay.
const (
	RelayConnected   = "CONNECTED"
	RelayUnreachable = "UNREACHABLE"
)

const (
	// grantRenewWindow is how long after its expiry a grant still renews.
	grantRenewWindow = 7 * 24 * time.Hour
	// grantRecheck is the longest the renewal loop sleeps: a bot's
	// computer that was paused wakes it late, so it looks again often.
	grantRecheck = time.Minute
	// grantBackoffMin and grantBackoffMax bound the wait after a renewal
	// the connect service did not answer. A grant lives 10 minutes and is
	// renewed at 5, so the cap stays well under half its life: a short
	// outage of the connect service leaves the engine without a grant for
	// at most about this long after the service is back.
	grantBackoffMin = time.Minute
	grantBackoffMax = 2 * time.Minute
	// grantBackoffDoublings caps the shift, past grantBackoffMax already.
	grantBackoffDoublings = 10
	// grantRenewTimeout bounds one renewal call, and the wait a new
	// connection spends on a renewal before it dials.
	grantRenewTimeout = 15 * time.Second
	// grantRenewFrom and grantRenewSpread place a grant's renewal at a
	// random point from 40% to 50% of its life, so an engine's agents,
	// whose renewals share one rate per engine key at the connect service,
	// do not all ask at once.
	grantRenewFrom   = 0.4
	grantRenewSpread = 0.1
	// grantRateJitter is the most added at random to the wait the connect
	// service asks for after RATE_LIMITED, so agents told the same wait
	// do not all come back in the same second.
	grantRateJitter = 10 * time.Second
)

// RelayOutcome is how one dial through the relay ended, for status: it
// carries no grant and no host.
type RelayOutcome struct {
	// Connected: the relay answered READY.
	Connected bool
	// Close is the relay's close name (RelayCloseByteLimit and the rest),
	// "" when the relay did not answer at all.
	Close string
	// Address is the database address the relay dialed (ip:port), for a
	// DATABASE_UNREACHABLE close that named one.
	Address string
	// Reach is the reach reason the close stands for: ADDRESS_REFUSED for
	// a host that resolves into a range the relay refuses, NO_ROUTE for a
	// database it could not reach, "" for a close about the relay or the
	// grant.
	Reach string
}

// RelayGrants is one agent's database relay grant (each agent has its own
// database, so its own grant): stored at collect, read for every
// connection the relay carries to that database, renewed at half its life
// and reported in status. Its token and its host name the person's
// database: nothing here logs them.
type RelayGrants struct {
	file     GrantFile
	renewer  GrantRenewer
	engineID string
	agent    string
	now      func() time.Time
	log      *slog.Logger

	// stepTurn makes one renewal at a time: the loop's and a dial's. A
	// channel, so a dial waiting its turn gives up when its context ends.
	stepTurn chan struct{}

	mu sync.Mutex
	// rebuild is told, on its own goroutine, when the agent's pool must
	// be built anew: a renewal changed the open-connection limit the pool
	// was sized for, or a refusal stopped the agent, whose open
	// connections then close.
	rebuild func()
	// databases are the databases the agent's credential names now (and
	// its .pending credential while one waits); nil while the agent has no
	// credential (a connect-only setup that waits for its address), when
	// the grant is not checked against them (Follow).
	databases func() []setupcode.Address
	// unlinked is set when the connect service stopped accepting a direct
	// grant (GRANT_INVALID, GRANT_TOO_OLD), which the engine deleted: the
	// agent is served unlinked (ACCESS_UNLINKED) until a new grant comes.
	unlinked *relaygrant.Unlinked
	// webOnly is the web-only check of a relay grant's database (nil: the
	// relay path, always). onDirect is set while the engine reaches a relay
	// grant's database directly because the network is no longer web-only;
	// it is kept in the grant file, so a restart or a reload builds the
	// pool for the path the engine decided. pathAt is the newest check's
	// start, and checking is set while one runs.
	webOnly  func(ctx context.Context, host string) (webOnly, ok bool)
	onDirect bool
	pathAt   time.Time
	checking bool
	token    string
	grant    relaygrant.Grant
	// received is when this machine got the grant, by its own clock, and
	// renewFrac where in the grant's life it renews. The engine never
	// compares the connect service's iat or exp with its own clock: its
	// renewal and the grant's expiry are received plus a part of the life
	// (exp - iat), so an engine clock that is off by minutes still renews
	// in time.
	received  time.Time
	renewFrac float64
	// renewNow is set when the relay refused a dial GRANT_EXPIRED: the
	// grant is renewed at once, whatever this machine thinks its age is.
	renewNow bool
	// jitter is a random number in [0, 1).
	jitter func() float64
	// refused is the renewal refusal that stopped renewing, until a new
	// grant is stored.
	refused error
	// failures counts the renewals in a row the service did not answer,
	// and retryAt is when the next one may run.
	failures int
	retryAt  time.Time
	// last is the newest dial's outcome, at lastAt.
	last   RelayOutcome
	lastAt time.Time
}

// RelayGrantOptions build RelayGrants. All but Renewer are required; a nil
// Renewer renews nothing, and the grant runs out.
type RelayGrantOptions struct {
	File     GrantFile
	Renewer  GrantRenewer
	EngineID string
	// Agent is the agent this store belongs to: a grant for another agent is
	// refused.
	Agent string
	Now   func() time.Time
	Log   *slog.Logger
	// Jitter is a random number in [0, 1), for the renewal's point in the
	// grant's life and the wait after RATE_LIMITED; nil is math/rand.
	Jitter func() float64
	// WebOnly is the web-only check (handoff.WebOnly.Decide) that decides,
	// from the renewal loop, whether a relay grant's database is reached
	// through the relay or, once the network is no longer web-only,
	// directly; a check that cannot tell (ok false) keeps the path. nil
	// always uses the relay.
	WebOnly func(ctx context.Context, host string) (webOnly, ok bool)
	// Reloaded is set when the engine serves its config again in the same
	// process (a reload), not at process start: a saved path then counts as
	// a check.
	Reloaded bool
}

// NewRelayGrants reads the stored grant. A file that does not hold a grant
// for this engine is ignored and logged, never used: the engine then
// connects directly.
func NewRelayGrants(o RelayGrantOptions) *RelayGrants {
	if o.File == nil || o.EngineID == "" || o.Agent == "" || o.Now == nil || o.Log == nil {
		panic("handoff: relay grants need a file, the engine id, a clock and a logger")
	}
	// The clock is read as wall time only: Go's monotonic reading stops
	// while the computer sleeps or its VM is paused, so a grant received
	// before a 20-minute pause would still look fresh after it, and the
	// next dial would present an expired grant. Every renewal and expiry
	// decision reads this clock.
	clock := o.Now
	now := func() time.Time { return clock().Round(0) }
	g := &RelayGrants{file: o.File, renewer: o.Renewer, engineID: o.EngineID, agent: o.Agent, now: now, log: o.Log, jitter: o.Jitter, webOnly: o.WebOnly}
	if g.jitter == nil {
		g.jitter = rand.Float64
	}
	g.stepTurn = make(chan struct{}, 1)
	stored, err := o.File.Load()
	token, refused := stored.Token, stored.Refused
	switch {
	case err != nil:
		g.log.Warn("read the stored database relay grant; the relay is not used", "err", err)
	case token == "":
		g.unlinked = stored.Unlinked
	default:
		gr, err := relaygrant.Parse(token)
		if err != nil || gr.EngineID != o.EngineID || gr.Agent != o.Agent {
			g.log.Warn("the stored database relay grant is not one for this engine and agent; the relay is not used")
			break
		}
		g.token, g.grant, g.refused = token, gr, refusalOf(refused)
		g.onDirect = !gr.Direct && stored.Path == PathDirect
		if o.Reloaded && !gr.Direct && stored.Path != "" {
			// On a reload a path the engine decided counts as a check now,
			// so a reload that follows a change of path checks again only
			// after pathMemo: a network that flips never reloads faster.
			// At process start the path is checked at once: the bot may
			// have moved to another network while the engine was down.
			g.pathAt = g.now()
		}
		g.stamp(loadedAt(gr, g.now()))
	}
	return g
}

// loadedAt is the receipt time of a grant read from the file at start,
// when the time it was received is not known: its age by this machine's
// clock (now - iat), held between none and its whole life. A clock that
// runs ahead renews early; one that runs behind renews late, and a dial
// the relay then refuses GRANT_EXPIRED renews at once.
func loadedAt(gr relaygrant.Grant, now time.Time) time.Time {
	age := min(max(now.Sub(gr.IssuedAt), 0), gr.ExpiresAt.Sub(gr.IssuedAt))
	return now.Add(-age)
}

// stamp records, under mu, that the stored grant was received at, and picks
// where in its life it renews.
func (g *RelayGrants) stamp(at time.Time) {
	g.received = at
	g.renewFrac = grantRenewFrom + grantRenewSpread*g.jitter()
	g.renewNow = false
}

// life is the grant's own life, exp - iat: the connect service's two
// times, never compared with this machine's clock.
func life(gr relaygrant.Grant) time.Duration { return gr.ExpiresAt.Sub(gr.IssuedAt) }

// localExpiry is when the stored grant runs out by this machine's clock.
func (g *RelayGrants) localExpiry() time.Time { return g.received.Add(life(g.grant)) }

// renewAt is when the stored grant is due for renewal by this machine's
// clock.
func (g *RelayGrants) renewAt() time.Time {
	return g.received.Add(time.Duration(float64(life(g.grant)) * g.renewFrac))
}

// Expires is when the stored grant runs out by this machine's clock (its
// receipt time plus its life), zero when there is none. The relay closes
// every connection at its grant's exp; the pool retires them before this.
func (g *RelayGrants) Expires() time.Time {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.token == "" {
		return time.Time{}
	}
	return g.localExpiry()
}

// Adopt stores token, the relay grant that came with the collected address
// a, once it passes the engine's own checks (ErrGrantNotOurs otherwise, and
// nothing is stored; a direct access's grant is AdoptDirect's). It replaces
// any grant stored before.
func (g *RelayGrants) Adopt(token string, a setupcode.Address) error {
	return g.adopt(token, a, false)
}

// AdoptOnDirectPath is Adopt for a relay grant whose collect found the
// network no longer web-only: the engine connects directly, and keeps and
// renews the grant meanwhile (CONTRACT.md, A relay access on the direct
// path).
func (g *RelayGrants) AdoptOnDirectPath(token string, a setupcode.Address) error {
	return g.adopt(token, a, true)
}

// adopt stores token, a relay grant, on the path the collect chose.
func (g *RelayGrants) adopt(token string, a setupcode.Address, onDirect bool) error {
	gr, err := g.ours(token, a)
	if err != nil || gr.Direct {
		return ErrGrantNotOurs
	}
	g.stepTurn <- struct{}{}
	defer func() { <-g.stepTurn }()
	return g.storeOn(token, gr, onDirect)
}

// ours is token parsed, once it is a grant for this engine and agent and
// for a's host and port; ErrGrantNotOurs otherwise.
func (g *RelayGrants) ours(token string, a setupcode.Address) (relaygrant.Grant, error) {
	gr, err := relaygrant.Parse(token)
	if err != nil || gr.EngineID != g.engineID || gr.Agent != g.agent || !gr.Matches(a.Host, a.Port) {
		return relaygrant.Grant{}, ErrGrantNotOurs
	}
	return gr, nil
}

// store saves token, a new grant, in place of the agent's grant, with no
// refusal: a new grant lifts the stop of the one it replaces. stepTurn is
// held.
func (g *RelayGrants) store(token string, gr relaygrant.Grant) error {
	return g.storeOn(token, gr, false)
}

// storeOn is store for a grant on the path onDirect chose at collect.
func (g *RelayGrants) storeOn(token string, gr relaygrant.Grant, onDirect bool) error {
	if err := g.file.Save(relaygrant.Stored{Token: token, Path: pathOf(gr, onDirect)}); err != nil {
		return fmt.Errorf("store the database relay grant: %w", err)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.token, g.grant, g.refused, g.unlinked, g.failures, g.retryAt, g.last, g.lastAt = token, gr, nil, nil, 0, time.Time{}, RelayOutcome{}, time.Time{}
	g.onDirect, g.pathAt = onDirect, g.now()
	g.stamp(g.now())
	return nil
}

// DropFor forgets the stored grant when it is for a's host and port: the
// engine reaches that database directly now.
func (g *RelayGrants) DropFor(a setupcode.Address) error {
	g.stepTurn <- struct{}{}
	defer func() { <-g.stepTurn }()
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.token == "" || !g.grant.Matches(a.Host, a.Port) {
		return nil
	}
	return g.forget()
}

// forget deletes the stored grant, with any refusal kept with it. mu is
// held.
func (g *RelayGrants) forget() error {
	if err := g.file.Remove(); err != nil {
		return fmt.Errorf("remove the database relay grant: %w", err)
	}
	g.token, g.grant, g.refused, g.unlinked, g.failures, g.retryAt = "", relaygrant.Grant{}, nil, nil, 0, time.Time{}
	g.onDirect, g.pathAt = false, time.Time{}
	return nil
}

// Matches reports whether the stored grant is a relay grant that names host
// and port and the engine uses the relay for it: a direct access's grant,
// and a relay grant while the network is no longer web-only, never carry a
// connection.
func (g *RelayGrants) Matches(host string, port int) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.token != "" && !g.directPath() && g.grant.Matches(host, port)
}

// directPath reports whether the engine reaches the grant's database
// directly: a direct access's grant, or a relay grant while the network is
// no longer web-only. mu is held.
func (g *RelayGrants) directPath() bool { return g.grant.Direct || g.onDirect }

// DirectPath is directPath, read under the lock.
func (g *RelayGrants) DirectPath() bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.directPath()
}

// Token is the grant a new connection presents, "" when there is none.
// A grant past half its life (a bot's computer that was paused) is
// renewed first, waiting at most grantRenewTimeout; a renewal that fails
// leaves the current grant.
func (g *RelayGrants) Token(ctx context.Context) string {
	token, _ := g.TokenAndExpiry(ctx)
	return token
}

// TokenAndExpiry is Token with that grant's expiry by this machine's clock
// (Expires), read together under one lock, so a renewal between two reads
// never pairs one grant's token with another's expiry. Zero expiry with
// no token.
func (g *RelayGrants) TokenAndExpiry(ctx context.Context) (string, time.Time) {
	if !g.DirectPath() && g.due(g.now()) {
		// A grant the engine never presents (a direct access's, or a relay
		// grant on the direct path) is renewed by Run alone, so a connect
		// service that hangs never delays a dial.
		g.Step(ctx)
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.token == "" {
		return "", time.Time{}
	}
	return g.token, g.localExpiry()
}

// Run renews the grant at half its life until ctx ends, and decides the
// path to a relay grant's database (StartPathCheck) on its own goroutine,
// so a check that hangs never delays a renewal.
func (g *RelayGrants) Run(ctx context.Context) {
	for {
		g.StartPathCheck(ctx)
		t := time.NewTimer(g.Step(ctx))
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		}
	}
}

// Step renews the grant when it is due and returns how long to wait
// before the next look, never more than grantRecheck. Waiting for another
// renewal and its own renewal take at most grantRenewTimeout together, and
// end with ctx.
func (g *RelayGrants) Step(ctx context.Context) time.Duration {
	caller := ctx
	ctx, cancel := context.WithTimeout(ctx, grantRenewTimeout)
	defer cancel()
	select {
	case g.stepTurn <- struct{}{}:
	case <-ctx.Done():
		// Another renewal still runs: it decides, and nothing changes here.
		return g.wait(g.now())
	}
	defer func() { <-g.stepTurn }()
	g.follow()
	now := g.now()
	if !g.due(now) {
		return g.wait(now)
	}
	g.mu.Lock()
	// The 7 days run from the grant's expiry by this machine's clock
	// (received plus its life), never from its signed exp. A direct
	// access's grant renews at any age: the connect service skips the
	// check for it.
	token, old, expired, onDirect := g.token, g.grant, g.localExpiry(), g.onDirect
	g.mu.Unlock()
	if !old.Direct && !onDirect && now.After(expired.Add(grantRenewWindow)) {
		g.refuse(ErrGrantTooOld)
		return grantRecheck
	}
	if g.renewer == nil {
		return grantRecheck
	}
	next, err := g.renewer.Renew(ctx, token)
	if err == nil {
		err = g.renewed(next, old)
	}
	var rl *RateLimitedError
	switch {
	case err == nil:
		g.log.Info("renewed the database relay grant")
	case endsAccess(err):
		g.stop(token, err)
	case (old.Direct || onDirect) && (errors.Is(err, ErrGrantTooOld) || errors.Is(err, ErrGrantInvalid)):
		g.unlink(old, err)
	case !old.Direct && !onDirect && renewalRefused(err):
		// On the direct path PLAN stops nothing: the engine keeps renewing,
		// as for a direct grant, with the backoff below.
		g.refuse(err)
	case errors.As(err, &rl):
		// The engine's agents share one renewal rate at the connect
		// service: come back when it says, plus a little at random so the
		// agents told the same wait spread out. Not a failure: no backoff.
		wait := rl.After + time.Duration(float64(grantRateJitter)*g.jitter())
		g.mu.Lock()
		g.retryAt = now.Add(wait)
		g.mu.Unlock()
		g.log.Info("the connect service asks to wait before renewing the database relay grant", "retryIn", wait.String())
	case caller.Err() != nil:
		// The caller gave up (a dial cancelled, the engine stopping), not
		// the connect service: no backoff, the next look asks again.
		g.log.Debug("a renewal of the database relay grant ended with its caller", "err", err)
	default:
		g.mu.Lock()
		g.failures++
		backoff := min(grantBackoffMin<<min(g.failures-1, grantBackoffDoublings), grantBackoffMax)
		g.retryAt = now.Add(backoff)
		g.mu.Unlock()
		g.log.Warn("renew the database relay grant; the engine keeps its grant and tries again", "err", err, "retryIn", backoff.String())
	}
	return g.wait(g.now())
}

// renewed stores next, the grant renewal returned for old, once it is a
// grant for the same access id, engine, agent, host and port: a renewed
// grant for another access id is refused (ErrGrantNotOurs) and the old one
// kept.
func (g *RelayGrants) renewed(next string, old relaygrant.Grant) error {
	gr, err := relaygrant.Parse(next)
	if err != nil || gr.EngineID != g.engineID || gr.Agent != g.agent || !gr.Renews(old) {
		return ErrGrantNotOurs
	}
	g.mu.Lock()
	path := pathOf(old, g.onDirect)
	g.mu.Unlock()
	if err := g.file.Save(relaygrant.Stored{Token: next, Path: path}); err != nil {
		return fmt.Errorf("store the database relay grant: %w", err)
	}
	g.mu.Lock()
	changed := g.rebuild
	if gr.Direct || gr.Limits.OpenConnections == old.Limits.OpenConnections {
		changed = nil
	}
	g.token, g.grant, g.failures, g.retryAt = next, gr, 0, time.Time{}
	g.stamp(g.now())
	g.mu.Unlock()
	if changed != nil {
		go changed()
	}
	return nil
}

// OnRebuild has f called when the agent's pool must be built anew: a
// renewal changed the grant's open-connection limit (the pool is sized
// once), or a refusal stopped the agent, whose open connections then close
// and whose new ones fail. A grant adopted with a collected address needs
// no such call: that happens only while the agent is connect-only, which
// has no pool, and its setup then ends in a rebuild (Pending's Changed).
func (g *RelayGrants) OnRebuild(f func()) {
	g.mu.Lock()
	g.rebuild = f
	g.mu.Unlock()
}

func (g *RelayGrants) refuse(err error) {
	g.mu.Lock()
	g.refused = err
	g.mu.Unlock()
	g.log.Warn("the database relay grant is not renewed", "reason", err.Error())
}

// due reports whether a renewal should run at now: a grant past its
// renewal point (40 to 50% of its life since it was received), or one the
// relay refused as expired, not refused by the connect service, outside a
// backoff.
func (g *RelayGrants) due(now time.Time) bool {
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.token == "" || g.refused != nil || now.Before(g.retryAt) {
		return false
	}
	return g.renewNow || !now.Before(g.renewAt())
}

// wait is how long the loop sleeps from now.
func (g *RelayGrants) wait(now time.Time) time.Duration {
	g.mu.Lock()
	defer g.mu.Unlock()
	next := g.renewAt()
	if g.retryAt.After(next) {
		next = g.retryAt
	}
	if d := next.Sub(now); g.token != "" && g.refused == nil && d > 0 && d < grantRecheck {
		return d
	}
	return grantRecheck
}

// Refusal is the renewal refusal that ended this agent's grant, with the
// status problem it stands for (ProblemRelayGrantRevoked or
// ProblemRelayPlanLimit); nil when none is final. The engine dials the
// relay no more with such a grant: no new one will come until the person
// sets the agent up again (Adopt).
func (g *RelayGrants) Refusal() (problem string, err error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.refusal()
}

// refusal is Refusal. mu is held.
func (g *RelayGrants) refusal() (problem string, err error) {
	switch {
	case g.refused == nil:
		return "", nil
	case g.grant.Direct:
		return ProblemAccessRevoked, g.refused
	case errors.Is(g.refused, ErrGrantPlan):
		return ProblemRelayPlanLimit, g.refused
	}
	return ProblemRelayGrantRevoked, g.refused
}

// Observe records how a dial through the relay ended, for status.
// A dial the relay refused GRANT_EXPIRED means the grant ran out by the
// relay's clock, whatever this machine's clock says: it is renewed at once.
func (g *RelayGrants) Observe(o RelayOutcome) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.last, g.lastAt = o, g.now()
	if !o.Connected && o.Close == RelayCloseGrantExpired {
		g.renewNow = true
	}
}

// For is the status of the relay for an agent whose database is host and
// port, or nil when the stored grant is not for it: status then has no
// relay.
func (g *RelayGrants) For(host string, port int) *RelayReport {
	if g == nil {
		return nil
	}
	return &RelayReport{g: g, host: host, port: port}
}

// RelayReport is status.relay for one agent, and its problem.
type RelayReport struct {
	g    *RelayGrants
	host string
	port int
}

// relayView is what status reads of the grants, at one time.
type relayView struct {
	grant relaygrant.Grant
	// expires is when the grant runs out by this machine's clock.
	expires time.Time
	refused error
	last    RelayOutcome
	lastAt  time.Time
	now     time.Time
	// onDirect: the engine connects directly; only an ended access is a
	// problem then.
	onDirect bool
}

func (r *RelayReport) view() (relayView, bool) {
	g := r.g
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.token == "" || g.grant.Direct || !g.grant.Matches(r.host, r.port) {
		return relayView{}, false
	}
	return relayView{grant: g.grant, expires: g.localExpiry(), refused: g.refused, last: g.last, lastAt: g.lastAt, now: g.now(), onDirect: g.onDirect}, true
}

// Status is status.relay, nil when the agent's database is not reached
// through the relay.
func (r *RelayReport) Status() *guidance.RelayStatus {
	v, ok := r.view()
	if !ok || v.onDirect {
		return nil
	}
	state := RelayConnected
	if v.problem() != "" {
		state = RelayUnreachable
	}
	return &guidance.RelayStatus{State: state, Region: relayRegion(v.grant.RelayHost), GrantExpiresAt: v.grant.ExpiresAt.UTC().Format(time.RFC3339)}
}

// problem is the status problem the view calls for, "" for none.
func (v relayView) problem() string {
	switch {
	case v.onDirect && endsAccess(v.refused):
		return ProblemRelayGrantRevoked
	case v.onDirect:
		// The relay's limits and dials do not apply to a direct
		// connection.
		return ""
	case errors.Is(v.refused, ErrGrantPlan):
		return ProblemRelayPlanLimit
	case v.refused != nil:
		return ProblemRelayGrantRevoked
	case v.last.Close == RelayCloseByteLimit && v.now.Before(nextUTCDay(v.lastAt)):
		return ProblemRelayByteLimit
	case v.now.Before(v.expires) && v.last.Reach == ReasonAddressRefused:
		return ProblemAddressInvalid
	case v.now.Before(v.expires) && v.last.Close == RelayCloseUnreachable:
		return ProblemRelayDatabaseUnreachable
	case !v.now.Before(v.expires), !v.lastAt.IsZero() && !v.last.Connected && v.last.Close != RelayCloseByteLimit:
		return ProblemDatabaseUnreachable
	}
	return ""
}

// AddProblem adds the relay's problem to ps and reports whether it added
// one: the caller then adds no DATABASE_UNREACHABLE of its own.
func (r *RelayReport) AddProblem(ps *guidance.Problems) bool {
	if added, decided := r.addAccessProblem(ps); decided {
		return added
	}
	v, ok := r.view()
	if !ok {
		return false
	}
	switch v.problem() {
	case ProblemRelayGrantRevoked:
		cmds := ps.Cmds
		ps.Add(ProblemRelayGrantRevoked, "the database relay grant is not renewed: "+v.refused.Error(),
			func(b *guidance.Steps) string { return relayRevokedSteps(b, cmds, v.refused) })
	case ProblemRelayPlanLimit:
		ps.Add(ProblemRelayPlanLimit, "the database relay grant is not renewed: "+v.refused.Error(), relayPlanSteps)
	case ProblemRelayByteLimit:
		reset := nextUTCDay(v.lastAt)
		ps.Add(ProblemRelayByteLimit, "the database relay's daily byte cap of "+byteSize(v.grant.Limits.DailyBytes)+" is reached; it resets at "+reset.Format(time.RFC3339),
			func(b *guidance.Steps) string { return relayByteSteps(b, v.grant.Limits.DailyBytes, reset) })
	case ProblemAddressInvalid:
		cmds := ps.Cmds
		ps.Add(ProblemAddressInvalid, "the database relay refuses the database's address: its host resolves to an address the relay never connects to",
			func(b *guidance.Steps) string { return addressInvalidSteps(b, cmds) })
	case ProblemRelayDatabaseUnreachable:
		dialed := v.last.Address
		ps.Add(ProblemRelayDatabaseUnreachable, RelayDatabaseMessage(dialed),
			func(b *guidance.Steps) string { return RelayDatabaseSteps(b, dialed) })
	case ProblemDatabaseUnreachable:
		msg := v.unreachable()
		ps.Add(ProblemDatabaseUnreachable, msg, func(b *guidance.Steps) string {
			b.AskPerson("Tell the person the database cannot be reached through the database relay, and why.")
			return "The agent cannot reach your database: " + msg + "."
		})
	default:
		return false
	}
	return true
}

// unreachable says why the relay does not carry the agent's connections.
func (v relayView) unreachable() string {
	switch {
	case !v.now.Before(v.expires) || v.last.Close == RelayCloseGrantExpired:
		return "the database relay grant ran out and the connect service could not renew it; the engine keeps trying"
	case v.last.Close == RelayCloseRateLimited:
		return "the database relay refuses new connections for a while after too many attempts; the engine retries"
	case v.last.Close != "":
		return "the database relay refused the connection (" + v.last.Close + "), an internal error; setting the agent up again on a new link fixes it"
	}
	return "the database relay does not answer; the engine retries"
}

// RelayDatabaseMessage is the message of RELAY_DATABASE_UNREACHABLE, with
// dialed, the database address the relay dialed ("" when it named none).
func RelayDatabaseMessage(dialed string) string {
	return "the database relay answers but could not reach the database" + atAddress(dialed) +
		": its host may have banned the relay's address after wrong passwords, an address every relay user shares (a ban clears in 30 minutes, or at once in the database's settings), or the database is down; the engine keeps trying"
}

// RelayDatabaseSteps are RELAY_DATABASE_UNREACHABLE's steps and person
// message.
func RelayDatabaseSteps(b *guidance.Steps, dialed string) string {
	b.AskPerson("Tell the person the database relay cannot reach their database: the likely ban and when it clears, or to check the database is up.")
	b.EndTurn("End your turn: the access's database works again once the ban is lifted or clears, or the database is back.")
	return "The agent's connection goes through BasaltVault's database relay, and the relay cannot reach your database" + atAddress(dialed) + ". " +
		"Its host may have banned the relay's address after wrong passwords: the ban clears in 30 minutes, or lift it now in the database's network or security settings. " +
		"If there is no ban, check that the database is up."
}

// atAddress is " at <dialed>" for an address, "" for none.
func atAddress(dialed string) string {
	if dialed == "" {
		return ""
	}
	return " at " + dialed
}

func relayRevokedSteps(b *guidance.Steps, cmds guidance.Commands, why error) string {
	b.AgentRunCommand(cmds.Init(), "Run this once, then show the person the new link it prints and follow its steps.")
	b.EndTurn("End your turn: the person approves the new link next.")
	return "The agent's connection to your database goes through BasaltVault's database relay, and it stops because " + revokedReason(why) +
		". To keep using it, approve the new link the agent gives you."
}

// relayLimitAtCollectSteps are RELAY_PLAN_LIMIT's steps for a web-only
// setup whose collect the account's limits refused: the engine keeps
// polling, so freeing a database is enough.
func relayLimitAtCollectSteps(b *guidance.Steps) string {
	b.AskPerson("Tell the person their BasaltVault account already uses the database relay for as many databases as its limits allow, so this access cannot connect yet.")
	b.EndTurn("End your turn: the person removes another database from the relay in their account; the engine then picks the connection up by itself.")
	return "Your BasaltVault account already uses the database relay for as many databases as its limits allow, so the agent cannot connect to this database yet. " +
		"Remove another database from the relay in your account: the agent picks this one up by itself while its setup link is still open, then tell the agent."
}

// relayRevokedAtCollectSteps are RELAY_GRANT_REVOKED's steps for a web-only
// setup whose collect the account refused: a new link, approved again.
func relayRevokedAtCollectSteps(b *guidance.Steps, cmds guidance.Commands, why error) string {
	b.AgentRunCommand(cmds.Init(), "Run this once, then show the person the new link it prints and follow its steps.")
	b.EndTurn("End your turn: the person approves the new link next.")
	return "The agent's connection to your database goes through BasaltVault's database relay, and BasaltVault did not allow it because " + revokedReason(why) +
		". To set the agent up, approve the new link the agent gives you."
}

// revokedReason is why RELAY_GRANT_REVOKED, as the person reads it.
func revokedReason(why error) string {
	switch {
	case errors.Is(why, ErrAccountDeleted):
		return "your BasaltVault account was deleted"
	case errors.Is(why, ErrGrantTooOld):
		return "the agent's machine was off for more than 7 days"
	case errors.Is(why, ErrGrantInvalid):
		return "BasaltVault no longer accepts its grant"
	case errors.Is(why, ErrAccessOtherAccount):
		return "this database access belongs to another BasaltVault account; sign in with the account this bot was set up with, or revoke the access there first"
	}
	return "the database relay was turned off for this database in your BasaltVault account"
}

func relayPlanSteps(b *guidance.Steps) string {
	b.AskPerson("Tell the person their BasaltVault account's alpha limits allow fewer databases through the database relay than they use.")
	b.EndTurn("End your turn: the person revokes another database in their account first.")
	return "Your BasaltVault account's alpha limits allow fewer databases through the database relay than you use, so the agent's connection stops. " +
		"Revoke another database in your account's console, then tell the agent."
}

func relayByteSteps(b *guidance.Steps, daily int64, reset time.Time) string {
	b.AskPerson("Tell the person the database relay's daily data cap is reached and when it resets.")
	b.EndTurn("End your turn: the access's database works again after the reset.")
	return "The agent used the database relay's daily cap of " + byteSize(daily) + ", so its database connection waits until " +
		reset.Format("15:04 MST") + " (" + reset.Format(time.RFC3339) + ")."
}

// relayRegion is status.relay.region of a relay host: db-relay-us is US.
func relayRegion(host string) string {
	region, _, _ := strings.Cut(strings.TrimPrefix(host, "db-relay-"), ".")
	return strings.ToUpper(region)
}

// nextUTCDay is the start of the UTC day after t: the relay's daily byte
// count resets then.
func nextUTCDay(t time.Time) time.Time {
	y, m, d := t.UTC().Date()
	return time.Date(y, m, d+1, 0, 0, 0, 0, time.UTC)
}

// gib is a gibibyte.
const gib = 1 << 30

// byteSize is n in GiB, GB or MB when it is a whole number of them.
func byteSize(n int64) string {
	switch {
	case n >= gib && n%gib == 0:
		return strconv.FormatInt(n/gib, 10) + " GiB"
	case n >= 1e9 && n%1e9 == 0:
		return strconv.FormatInt(n/1e9, 10) + " GB"
	case n >= 1e6 && n%1e6 == 0:
		return strconv.FormatInt(n/1e6, 10) + " MB"
	}
	return strconv.FormatInt(n, 10) + " bytes"
}

// RelayGrantSet is the engine's relay grants, one per agent. Nothing
// looks a grant up across agents: each agent's connections use only its
// own (Agent).
type RelayGrantSet struct {
	agents []string
	grants map[string]*RelayGrants
}

// NewRelayGrantSet opens the grants of agents, in order, with open.
func NewRelayGrantSet(agents []string, open func(agent string) *RelayGrants) *RelayGrantSet {
	s := &RelayGrantSet{grants: make(map[string]*RelayGrants, len(agents))}
	for _, a := range agents {
		if _, ok := s.grants[a]; ok {
			continue
		}
		s.agents = append(s.agents, a)
		s.grants[a] = open(a)
	}
	return s
}

// Agent is agent's grants; nil for a nil set or an agent it does not
// hold.
func (s *RelayGrantSet) Agent(agent string) *RelayGrants {
	if s == nil {
		return nil
	}
	return s.grants[agent]
}

// Run renews every agent's grant until ctx ends.
func (s *RelayGrantSet) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for _, a := range s.agents {
		g := s.grants[a]
		wg.Go(func() { g.Run(ctx) })
	}
	wg.Wait()
}
