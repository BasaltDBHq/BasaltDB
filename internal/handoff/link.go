package handoff

import (
	"context"
	"errors"
	"log/slog"
	"sync"
	"time"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
)

// The engine's signed link (CONTRACT.md, Accounts on the connect service,
// The engine's signed link): a setup whose sign-in recorded a database
// access makes it the account's only on a signed call of the engine for the
// SET_UP hold its setup made. For a code with a target that call is the
// engine's collect of that hold; for a connect-only code without network
// WEB_ONLY, LinkAccess, after the person's Yes, signed over the address the
// person confirmed. Linker makes those calls for every agent of an
// agent-operated engine, only for a setupId its own engine.json records (a
// pending setup with a target, or a link), through the collect window (the
// code's life plus the service's 30-minute hold). A direct access's link is
// never refused for the account: the engine serves its agent whether or not
// it is linked, and only CLOCK_SKEW reaches status. Once the account
// service made the access active, the answer carries the access's grant
// (CONTRACT.md, A grant for a direct access): the engine keeps calling until
// an answer carries one it takes, or the window ended.

// holdAfterExpiry is how long after a code's expiry the engine still
// collects or links for it: the service's 30-minute hold.
const holdAfterExpiry = setupcode.CollectWindow - setupcode.Lifetime

// TargetLink is the link a pending setup with a target keeps once it
// leaves engine.json before the engine collected its hold: a code that
// names an agent and carries the engine's key, so its sign-in recorded a
// database access. nil for any other setup, and for a certificateChanged
// one, whose own collect (Repin) is the signed call.
func TargetLink(s config.Setup) *config.Link {
	p, err := setupcode.Decode(s.Code)
	if err != nil || p.ConnectOnly() || p.SetupID != s.SetupID || p.Engine == nil || p.Agent == nil || s.CertificateChanged {
		return nil
	}
	t := linkAddress(setupcode.Address(*p.Target))
	return &config.Link{SetupID: s.SetupID, ExpiresAt: s.ExpiresAt, Fingerprint: s.Fingerprint, Target: &t}
}

// confirmedLink is the link the person's Yes to db keeps for connect-only
// setup s: nil for a WEB_ONLY code (its collect is the signed call) and for
// a code without the engine's key (its setup recorded no access).
func confirmedLink(s config.Setup, db setupcode.Address) *config.Link {
	p, err := setupcode.Decode(s.Code)
	if err != nil || !p.ConnectOnly() || p.Engine == nil || p.Agent == nil || p.Network == setupcode.NetworkWebOnly {
		return nil
	}
	a := linkAddress(db)
	return &config.Link{SetupID: s.SetupID, ExpiresAt: s.ExpiresAt, Fingerprint: s.Fingerprint, Address: &a}
}

func linkAddress(a setupcode.Address) config.LinkAddress {
	c := a.Canonical()
	return config.LinkAddress{Host: c.Host, Port: c.Port, Database: c.Database, Tenant: c.Tenant}
}

func addressOf(l config.LinkAddress) setupcode.Address {
	return setupcode.Address{Host: l.Host, Port: l.Port, Database: l.Database, Tenant: l.Tenant}
}

// LinkFiles are every agent's entry in engine.json as the link loop reaches
// them: handofffiles.EngineLinks.
type LinkFiles interface {
	Agents() ([]config.Agent, error)
	// DropLink deletes agent's link when it is still the one for setup id.
	DropLink(agent, id string) error
}

// LinkClient makes the signed calls: *Client on the engine's shared
// schedule.
type LinkClient interface {
	Collect(ctx context.Context, setupID, fingerprint string) (Collected, error)
	Link(ctx context.Context, setupID, fingerprint string, a setupcode.Address) (string, error)
}

// DirectGrants keeps each agent's direct access grant: *RelayGrantSet.
type DirectGrants interface {
	// AdoptDirect stores token for agent once it is a direct grant for
	// this engine, the agent and a's host and port; ErrGrantNotOurs
	// otherwise.
	AdoptDirect(agent, token string, a setupcode.Address) error
	// Supersede forgets agent's relay grant for a's host and port once a
	// new access to that database was linked with no direct grant.
	Supersede(agent string, a setupcode.Address) error
}

// acceptedEvery is how often the engine calls again for a link the
// service accepted without a grant: the grant's renewal cadence, half its
// 10-minute life, not every 15 seconds for the whole collect window.
const acceptedEvery = 5 * time.Minute

// LinkerOptions build a Linker.
type LinkerOptions struct {
	Files  LinkFiles
	Client LinkClient
	// Grants keeps the grant a link's answer carries.
	Grants DirectGrants
	Log    *slog.Logger
	Now    func() time.Time
}

// Linker is an agent-operated engine's link loop, for all its agents.
type Linker struct {
	o     LinkerOptions
	nudge chan struct{}
	mu    sync.Mutex
	// collected are the setups whose SET_UP hold this run collected with a
	// grant the engine took: their link is done.
	collected map[string]bool
	// skewed are the agents whose last call was refused CLOCK_SKEW.
	skewed map[string]bool
	// accepted are the setups whose link the service accepted without a
	// grant, with when the engine calls again (acceptedEvery).
	accepted map[string]time.Time
}

// NewLinker is the link loop of o.
func NewLinker(o LinkerOptions) *Linker {
	if o.Files == nil || o.Client == nil || o.Grants == nil || o.Log == nil || o.Now == nil {
		panic("handoff: a linker needs its files, a client, the grants, a logger and a clock")
	}
	return &Linker{o: o, nudge: make(chan struct{}, 1), collected: map[string]bool{}, skewed: map[string]bool{}, accepted: map[string]time.Time{}}
}

// Run reads engine.json and makes the calls every 15 seconds (a link
// accepted without a grant every acceptedEvery), and at once after Nudge,
// until ctx ends.
func (l *Linker) Run(ctx context.Context) {
	for {
		l.Step(ctx)
		t := time.NewTimer(fastEvery)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-l.nudge:
			t.Stop()
		case <-t.C:
		}
	}
}

// Nudge has the loop read engine.json and call at once (a status call),
// without waiting for it: the calls still take their turn on the schedule,
// and a link accepted without a grant still waits its acceptedEvery.
func (l *Linker) Nudge() {
	select {
	case l.nudge <- struct{}{}:
	default:
	}
}

// linkWork is one call the step makes: a collect of a target's hold, or
// LinkAccess for a confirmed address.
type linkWork struct {
	agent, id, fingerprint string
	until                  time.Time
	target, address        *setupcode.Address
	// fromLink: the work is the agent's link, deleted once it is done.
	fromLink bool
}

// Step is one read of engine.json and, for each agent with a setup or a
// link to link, one call. A RATE_LIMITED answer ends the step: no call is
// made for any setup until the wait passed.
func (l *Linker) Step(ctx context.Context) {
	agents, err := l.o.Files.Agents()
	if err != nil {
		l.o.Log.Warn("read the agents' links in engine.json", "err", err)
		return
	}
	for _, a := range agents {
		w, ok := l.work(a)
		if !ok {
			l.setSkewed(a.Name, false)
			continue
		}
		if l.waiting(w.id) {
			continue
		}
		if !l.call(ctx, w) {
			return
		}
	}
}

// work is the call a's entry asks for now, or false: none, the window
// ended, or its hold was collected (a link that is done is deleted).
func (l *Linker) work(a config.Agent) (linkWork, bool) {
	now := l.o.Now()
	if s := a.Setup; s != nil {
		if tl := TargetLink(*s); tl != nil {
			w, ok := l.linkWork(a.Name, *tl, now)
			w.fromLink = false
			if ok || a.Link == nil {
				return w, ok
			}
		}
	}
	if a.Link == nil {
		return linkWork{}, false
	}
	w, ok := l.linkWork(a.Name, *a.Link, now)
	if !ok {
		l.drop(a.Name, a.Link.SetupID)
	}
	return w, ok
}

// linkWork is lk's call, or false when its window ended or its hold was
// collected.
func (l *Linker) linkWork(agent string, lk config.Link, now time.Time) (linkWork, bool) {
	exp, err := lk.Expires()
	if err != nil {
		return linkWork{}, false
	}
	w := linkWork{agent: agent, id: lk.SetupID, fingerprint: lk.Fingerprint, until: exp.Add(holdAfterExpiry), fromLink: true}
	switch {
	case lk.Target != nil:
		t := addressOf(*lk.Target)
		w.target = &t
	case lk.Address != nil:
		a := addressOf(*lk.Address)
		w.address = &a
	default:
		return linkWork{}, false
	}
	l.mu.Lock()
	done := l.collected[lk.SetupID]
	l.mu.Unlock()
	if done || !now.Before(w.until) {
		return linkWork{}, false
	}
	return w, true
}

// call makes w's call and reports whether the step goes on (false after
// RATE_LIMITED or when ctx ended). The link is done once an answer carries
// a grant the engine took for the linked address.
func (l *Linker) call(ctx context.Context, w linkWork) bool {
	var (
		err      error
		grant    string
		at       setupcode.Address
		accepted bool
	)
	if w.target != nil {
		var got Collected
		got, err = l.o.Client.Collect(ctx, w.id, w.fingerprint)
		// The hold tells the engine the setup ran: only a SET_UP hold of the
		// code's own target counts, and only its grant is taken.
		if err == nil && got.SetUp() && got.Address.Canonical() == w.target.Canonical() {
			grant, at, accepted = got.RelayGrant, *w.target, true
		}
	} else {
		grant, err = l.o.Client.Link(ctx, w.id, w.fingerprint, *w.address)
		at, accepted = *w.address, err == nil
	}
	done := accepted && l.adopt(w, grant, at)
	if accepted && !done {
		l.acceptedWithoutGrant(w, grant, at)
	}
	var rl *RateLimitedError
	switch {
	case ctx.Err() != nil:
		return false
	case errors.As(err, &rl):
		// The schedule holds every call back; no problem, no state change.
		return false
	case errors.Is(err, ErrClockSkew):
		l.o.Log.Warn("the connect service refused the engine's link: this machine's clock is more than 5 minutes off", "setupId", w.id)
		l.setSkewed(w.agent, true)
		return true
	case errors.Is(err, ErrUnimplemented):
		// An older service that does not know LinkAccess: the link ends.
		l.o.Log.Warn("the connect service does not serve the engine's link; it is not sent again", "setupId", w.id)
		done = true
	case errors.Is(err, ErrNotHeld):
		// No hold yet, or none any more: keep trying until the window ends.
	case err != nil:
		l.o.Log.Warn("link the database access to the account", "setupId", w.id, "err", err)
	}
	l.setSkewed(w.agent, false)
	if !done {
		return true
	}
	l.o.Log.Info("the engine's signed link for the setup was taken with the access's grant", "setupId", w.id)
	if w.target != nil {
		l.mu.Lock()
		l.collected[w.id] = true
		l.mu.Unlock()
	}
	if w.fromLink {
		l.drop(w.agent, w.id)
	}
	return true
}

// adopt stores grant, the direct access's grant an answer for w carried for
// the address at, and reports whether it was taken. No grant yet (the
// account service has not made the access active, or refused it), or one
// the engine refuses, leaves the link to call again.
func (l *Linker) adopt(w linkWork, grant string, at setupcode.Address) bool {
	if grant == "" {
		return false
	}
	if err := l.o.Grants.AdoptDirect(w.agent, grant, at); err != nil {
		l.o.Log.Warn("the grant that came with the engine's signed link is not taken; the engine asks again", "setupId", w.id, "err", err)
		return false
	}
	return true
}

// acceptedWithoutGrant handles a link the service accepted with no grant
// the engine took: it calls again only every acceptedEvery. When the
// answer carried no grant at all, the new access to at's database is
// linked, so a relay grant of the old access for it is forgotten
// (Supersede). An answer with a grant the engine refused forgets nothing:
// a relay access's own SET_UP hold carries its relay grant, which
// AdoptDirect refuses.
func (l *Linker) acceptedWithoutGrant(w linkWork, grant string, at setupcode.Address) {
	if grant == "" {
		if err := l.o.Grants.Supersede(w.agent, at); err != nil {
			l.o.Log.Warn("forget the relay grant of the database's old access", "setupId", w.id, "err", err)
		}
	}
	l.mu.Lock()
	l.accepted[w.id] = l.o.Now().Add(acceptedEvery)
	l.mu.Unlock()
}

// waiting reports whether setup id's link was accepted without a grant and
// its next call is not due yet.
func (l *Linker) waiting(id string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	next, ok := l.accepted[id]
	return ok && l.o.Now().Before(next)
}

// drop deletes agent's link for setup id, once it is done or its window
// ended; engine.json without it is the same.
func (l *Linker) drop(agent, id string) {
	if err := l.o.Files.DropLink(agent, id); err != nil {
		l.o.Log.Warn("delete the finished link from engine.json", "setupId", id, "err", err)
	}
}

func (l *Linker) setSkewed(agent string, skewed bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if skewed {
		l.skewed[agent] = true
		return
	}
	delete(l.skewed, agent)
}

// For is agent's report for status.
func (l *Linker) For(agent string) *LinkReport { return &LinkReport{l: l, agent: agent} }

// LinkReport is one agent's link for status: it collects at once on status
// (Nudge) and reports CLOCK_SKEW.
type LinkReport struct {
	l     *Linker
	agent string
}

// Nudge has the link loop call at once.
func (r *LinkReport) Nudge() { r.l.Nudge() }

// AddProblem adds CLOCK_SKEW to ps while the agent's last link call was
// refused for the clock.
func (r *LinkReport) AddProblem(ps *guidance.Problems) {
	r.l.mu.Lock()
	skewed := r.l.skewed[r.agent]
	r.l.mu.Unlock()
	if skewed {
		ps.Add(ProblemClockSkew, "the clock of this machine is more than 5 minutes off; the agent cannot link its database access to the BasaltVault account until it is set right", linkClockSkewSteps)
	}
}

// linkClockSkewSteps: CLOCK_SKEW for the engine's signed link.
func linkClockSkewSteps(b *guidance.Steps) string {
	b.AskPerson("Tell the person the clock of this machine is more than 5 minutes off, so the agent cannot link its database access to their BasaltVault account until it is set right.")
	b.EndTurn("End your turn: the person fixes the clock next.")
	return "The clock of the agent's machine is more than 5 minutes off, so the agent cannot link its database access to your BasaltVault account. Set the machine's clock right (turn on automatic time), then tell the agent."
}
