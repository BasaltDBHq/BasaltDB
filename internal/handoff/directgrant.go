package handoff

import (
	"errors"
	"fmt"
	"time"

	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
)

// A grant for a direct access (CONTRACT.md, Accounts on the connect
// service, A grant for a direct access): a remote setup's access belongs to
// a BasaltVault account, which can end it whether the engine reaches the
// database through the relay or directly. BasaltVault is not on a direct
// engine's path to its database, so the engine stops the agent itself when
// a renewal of the access's grant is refused because the access ended
// (REVOKED, ACCOUNT_DELETED). Nothing else stops it: a connect service that
// does not answer never does.

// The values of the grant file's refused field: the renewal refusals that
// ended the access, kept across restarts.
const (
	RefusedRevoked        = "REVOKED"
	RefusedAccountDeleted = "ACCOUNT_DELETED"
)

// The status problems of a direct access's grant.
const (
	// ProblemAccessRevoked: the access ended, and the engine stopped
	// serving the agent until it is set up again.
	ProblemAccessRevoked = "ACCESS_REVOKED"
	// ProblemAccessUnlinked (WARNING): the connect service no longer
	// accepts the agent's direct grant, which the engine deleted; the
	// agent is served unlinked.
	ProblemAccessUnlinked = "ACCESS_UNLINKED"
)

// endsAccess reports whether err is a renewal refusal that means the access
// ended: it stops the agent on either path, and is kept in the grant file.
// A relay grant's status problem stays RELAY_GRANT_REVOKED.
func endsAccess(err error) bool {
	return errors.Is(err, ErrGrantRevoked) || errors.Is(err, ErrAccountDeleted)
}

// refusedCode is the grant file's refused value for err, an endsAccess
// refusal.
func refusedCode(err error) string {
	if errors.Is(err, ErrAccountDeleted) {
		return RefusedAccountDeleted
	}
	return RefusedRevoked
}

// refusalOf is the refusal a grant file's refused value stands for; nil
// for none, and for a value the engine does not know, which stops nothing.
func refusalOf(refused string) error {
	switch refused {
	case RefusedRevoked:
		return ErrGrantRevoked
	case RefusedAccountDeleted:
		return ErrAccountDeleted
	}
	return nil
}

// AdoptDirect stores token, a direct access's grant that came with the
// engine's signed link for the address a (the code's target, or the
// address the person confirmed), once it passes the engine's own checks:
// the connect service's audience, this engine, this agent, a's host and
// port (ErrGrantNotOurs otherwise, and nothing is stored). It replaces the
// agent's earlier grant, a relay grant for the same database included:
// a new access on the database ends the old one (BasaltVault revokes a
// relay access once a direct access to its database is active), so the
// agent goes on directly, stoppable through the new access. Only a relay
// grant of the same access, not refused, is kept. A grant of an access
// that ended here is never taken again (ErrGrantNotOurs).
func (g *RelayGrants) AdoptDirect(token string, a setupcode.Address) error {
	gr, err := g.ours(token, a)
	if err != nil || !gr.Direct {
		return ErrGrantNotOurs
	}
	g.stepTurn <- struct{}{}
	defer func() { <-g.stepTurn }()
	g.mu.Lock()
	held := g.token != ""
	ended := held && endsAccess(g.refused) && g.grant.AccessID == gr.AccessID
	keep := held && !g.grant.Direct && g.refused == nil && g.grant.AccessID == gr.AccessID && g.grant.Matches(gr.Host, gr.Port)
	g.mu.Unlock()
	switch {
	case ended:
		return ErrGrantNotOurs
	case keep:
		return nil
	}
	return g.store(token, gr)
}

// Follow has the grant follow the agent's database: the engine renews a
// grant, and lets its refusal stop the agent, only while the grant's host
// and port are one of the databases dbs names now (the agent's credential,
// and its .pending credential while one waits). A grant for any other
// database belongs to an access the agent no longer uses: it is deleted,
// with any refusal kept with it, and stops nothing. nil dbs checks nothing
// (an agent with no credential yet, whose grant came with its collected
// address). It checks at once, then at every renewal step.
func (g *RelayGrants) Follow(dbs func() []setupcode.Address) {
	g.stepTurn <- struct{}{}
	defer func() { <-g.stepTurn }()
	g.mu.Lock()
	g.databases = dbs
	g.mu.Unlock()
	g.follow()
}

// follow deletes the stored grant when it is not for a database the agent
// uses now. stepTurn is held.
func (g *RelayGrants) follow() {
	g.mu.Lock()
	dbs, token, unlinked := g.databases, g.token, g.unlinked
	host, port := g.grant.Host, g.grant.Port
	if token == "" && unlinked != nil {
		host, port = unlinked.Host, unlinked.Port
	}
	g.mu.Unlock()
	if dbs == nil || (token == "" && unlinked == nil) {
		return
	}
	now := dbs()
	if len(now) == 0 {
		// No credential this engine can read names a database: nothing to
		// compare with, so nothing is deleted.
		return
	}
	for _, db := range now {
		if (relaygrant.Grant{Host: host, Port: port}).Matches(db.Host, db.Port) {
			return
		}
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	if g.token != token || g.unlinked != unlinked {
		return
	}
	if err := g.forget(); err != nil {
		g.log.Warn("delete the grant of a database the agent no longer uses", "err", err)
		return
	}
	g.log.Info("the agent no longer uses the database its grant is for; the grant is deleted and stops nothing")
}

// stop keeps err, a refusal that ended the access, beside token in the
// grant file, so a restart keeps the agent stopped, and has the agent's
// pool built anew: its open connections close and its new ones fail.
// stepTurn is held.
func (g *RelayGrants) stop(token string, err error) {
	g.mu.Lock()
	path := pathOf(g.grant, g.onDirect)
	g.mu.Unlock()
	if serr := g.file.Save(relaygrant.Stored{Token: token, Refused: refusedCode(err), Path: path}); serr != nil {
		g.log.Warn("keep the ended access in the grant file; the agent stays stopped until the engine restarts", "err", serr)
	}
	g.mu.Lock()
	g.refused = err
	rebuild := g.rebuild
	g.mu.Unlock()
	g.log.Warn("the agent's database access ended; the engine stops serving the agent", "reason", err.Error())
	if rebuild != nil {
		go rebuild()
	}
}

// unlink deletes old, a direct grant the connect service no longer accepts
// (GRANT_INVALID, GRANT_TOO_OLD): that does not mean the access ended, so
// the agent is served unlinked, with the warning ACCESS_UNLINKED. The file
// keeps the grant's database in its place, so a restart or a reload keeps
// the warning. stepTurn is held.
func (g *RelayGrants) unlink(old relaygrant.Grant, err error) {
	u := &relaygrant.Unlinked{Host: old.Host, Port: old.Port, Relay: !old.Direct, Reason: unlinkReason(err)}
	if serr := g.keepUnlinked(u); serr != nil {
		g.log.Warn("delete the grant the connect service no longer accepts", "err", serr)
		return
	}
	g.log.Warn("the connect service no longer accepts the agent's grant; the engine deletes it and serves the agent unlinked", "reason", err.Error())
}

// keepUnlinked deletes the agent's grant, with any refusal, and keeps u,
// its database, in the grant file in its place. stepTurn is held.
func (g *RelayGrants) keepUnlinked(u *relaygrant.Unlinked) error {
	if err := g.file.Save(relaygrant.Stored{Unlinked: u}); err != nil {
		return err
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.token, g.grant, g.refused, g.failures, g.retryAt = "", relaygrant.Grant{}, nil, 0, time.Time{}
	g.unlinked = u
	g.onDirect, g.pathAt = false, time.Time{}
	return nil
}

// Stopped is the tool error of an agent whose access ended (UNAVAILABLE
// reason ACCESS_REVOKED, never retried), on the direct path or the relay
// path; nil while the agent is served.
func (g *RelayGrants) Stopped() error {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.stopped()
}

// stopped is Stopped. mu is held.
func (g *RelayGrants) stopped() error {
	if !endsAccess(g.refused) {
		return nil
	}
	return &AccessRevokedError{Why: g.refused}
}

// DialRefusal is Dial's refusal alone.
func (g *RelayGrants) DialRefusal(exempt bool) error {
	_, err := g.Dial(exempt)
	return err
}

// Dial is, read together, how a new connection of the agent goes: direct
// (a direct access's grant, or a relay grant on the direct path), and why
// it fails before it dials: the access ended (Stopped), or a relay grant is
// not renewed on the relay path; nil when it dials. exempt is a login that
// sets the agent up again or removes it: on the direct path it is never
// stopped.
func (g *RelayGrants) Dial(exempt bool) (direct bool, refused error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	direct = g.directPath()
	switch {
	case exempt && direct:
		return true, nil
	case g.stopped() != nil:
		return direct, g.stopped()
	case direct:
		// A relay grant that is not renewed stops no direct connection.
		return true, nil
	}
	problem, err := g.refusal()
	if err == nil {
		return false, nil
	}
	return false, errors.Join(errors.New(problem+": the database relay grant is not renewed, so the engine does not dial the relay"), err)
}

// AccessRevokedError is an agent whose access ended with Why (ErrGrantRevoked
// or ErrAccountDeleted). It unwraps to its tool error, UNAVAILABLE reason
// ACCESS_REVOKED, which is never retried, and to Why.
type AccessRevokedError struct{ Why error }

func (e *AccessRevokedError) Error() string { return accessRevokedMessage(e.Why) }

func (e *AccessRevokedError) Unwrap() []error {
	return []error{&toolresult.ToolError{Code: guidance.CodeUnavailable, Reason: guidance.ReasonAccessRevoked, Message: e.Error()}, e.Why}
}

// accessRevokedMessage is the agent's message for an access that ended
// with why.
func accessRevokedMessage(why error) string {
	return "the agent's BasaltVault database access ended (" + accessEndedReason(why) + "), so the engine stopped serving it; only status works until the person sets the agent up again"
}

// accessEndedReason says, for the agent, why the access ended.
func accessEndedReason(why error) string {
	if errors.Is(why, ErrAccountDeleted) {
		return "the BasaltVault account was deleted"
	}
	return "it was revoked in the BasaltVault account, or BasaltDB was removed from the database"
}

// addAccessProblem adds the direct grant's problem to ps: ACCESS_REVOKED
// once the access ended, ACCESS_UNLINKED once the grant was deleted.
// decided is false when the grant is a relay grant, or there is none and
// nothing was unlinked: the relay's own problems apply. added reports
// whether the problem says why the database cannot be reached.
func (r *RelayReport) addAccessProblem(ps *guidance.Problems) (added, decided bool) {
	g := r.g
	g.mu.Lock()
	token, gr, refused, unlinked := g.token, g.grant, g.refused, g.unlinked
	g.mu.Unlock()
	cmds := ps.Cmds
	switch {
	case token != "" && gr.Direct && endsAccess(refused):
		ps.Add(ProblemAccessRevoked, accessRevokedMessage(refused),
			func(b *guidance.Steps) string { return AccessRevokedSteps(b, cmds, refused) })
		return true, true
	case token != "" && gr.Direct:
		return false, true
	case token == "" && unlinked != nil && unlinked.Relay && unlinked.WebOnly:
		// The relay path ended, and the network is web-only again: the
		// database cannot be reached without the relay.
		why := unlinkError(unlinked.Reason)
		ps.Add(ProblemRelayGrantRevoked, "the database relay grant is not renewed: "+why.Error(),
			func(b *guidance.Steps) string { return relayRevokedSteps(b, cmds, why) })
		return true, true
	case token == "" && unlinked != nil:
		ps.Add(ProblemAccessUnlinked, "BasaltVault no longer accepts the agent's grant for its database access, so the engine deleted it and serves the agent unlinked: revoking the access in the BasaltVault account no longer stops the agent until it is set up again",
			func(b *guidance.Steps) string { return accessUnlinkedSteps(b, cmds) })
		return false, true
	}
	return false, false
}

// AccessRevokedSteps are the next steps of an ended access, for the status
// problem ACCESS_REVOKED and a tool's UNAVAILABLE reason ACCESS_REVOKED:
// the person decides whether to set the agent up again.
func AccessRevokedSteps(b *guidance.Steps, cmds guidance.Commands, why error) string {
	b.AskPerson("Tell the person the agent's access to their database was ended in BasaltVault, and ask whether to set the agent up again.")
	b.AgentRunCommand(cmds.Init(), "On the person's yes, run this once, then show the person the new link it prints and follow its steps.")
	b.EndTurn("End your turn: the person signs in and approves the new link next.")
	return "The agent's access to your database was set up through BasaltVault, and it stopped because " + personAccessEndedReason(why) +
		". To use it again, say yes to setting it up again and approve the new link the agent gives you, signed in with your BasaltVault account."
}

// personAccessEndedReason says, for the person, why the access ended.
func personAccessEndedReason(why error) string {
	if errors.Is(why, ErrAccountDeleted) {
		return "your BasaltVault account was deleted"
	}
	return "the access was revoked in your BasaltVault account, or BasaltDB was removed from the database"
}

// accessUnlinkedSteps: the agent is served unlinked; the person decides
// whether to link it again.
func accessUnlinkedSteps(b *guidance.Steps, cmds guidance.Commands) string {
	b.AskPerson("Tell the person BasaltVault no longer accepts the link between the agent and their BasaltVault account, and ask whether to link it again.")
	b.AgentRunCommand(cmds.Init(), "On the person's yes, run this once, then show the person the new link it prints and follow its steps.")
	b.EndTurn("End your turn: the person signs in on the new link next.")
	return "The agent keeps working, but BasaltVault no longer accepts its link to your BasaltVault account, so revoking it there no longer stops it. " +
		"To link it again, say yes and open the new link the agent gives you, signed in with your BasaltVault account."
}

// Stopped is the tool error of an agent whose access ended, for status's
// admission of every other tool: RelayGrants.Stopped.
func (r *RelayReport) Stopped() error { return r.g.Stopped() }

// AdoptDirect is agent's AdoptDirect; ErrGrantNotOurs for an agent the
// set does not know.
func (s *RelayGrantSet) AdoptDirect(agent, token string, a setupcode.Address) error {
	g := s.Agent(agent)
	if g == nil {
		return ErrGrantNotOurs
	}
	return g.AdoptDirect(token, a)
}

// Supersede forgets a relay grant for a's host and port once a new access
// to that database was linked (its SET_UP hold collected, or LinkAccess
// accepted) and the answer carried no grant the engine took: a new access
// on the database ends the old one, so the old access's REVOKED must not stop
// the agent. It never stops the agent: the grant's stop, if one came
// first, goes with it, and the agent is served directly and unlinked
// (ACCESS_UNLINKED, not a relay warning: the new access is not a relay
// access), kept in the grant file, and its pool is built anew. Nothing
// changes for a direct grant or a grant for another database.
func (g *RelayGrants) Supersede(a setupcode.Address) error {
	g.stepTurn <- struct{}{}
	defer func() { <-g.stepTurn }()
	g.mu.Lock()
	relay := g.token != "" && !g.grant.Direct && g.grant.Matches(a.Host, a.Port)
	u := &relaygrant.Unlinked{Host: g.grant.Host, Port: g.grant.Port}
	rebuild := g.rebuild
	g.mu.Unlock()
	if !relay {
		return nil
	}
	if err := g.keepUnlinked(u); err != nil {
		return fmt.Errorf("forget the relay grant of the old access: %w", err)
	}
	g.log.Info("a new access to the agent's database was linked; the engine forgets the relay grant of the old one, which no longer stops the agent")
	if rebuild != nil {
		// The pool leaves the relay path, or a stop the old access's
		// REVOKED made.
		go rebuild()
	}
	return nil
}

// Supersede is agent's Supersede; nil for an agent the set does not know.
func (s *RelayGrantSet) Supersede(agent string, a setupcode.Address) error {
	g := s.Agent(agent)
	if g == nil {
		return nil
	}
	return g.Supersede(a)
}
