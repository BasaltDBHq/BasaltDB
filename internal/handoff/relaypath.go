package handoff

import (
	"context"
	"errors"
	"time"

	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant"
)

// A relay access on the direct path (CONTRACT.md, Accounts on the connect
// service, A relay access on the direct path; Setup, Web-only networks,
// Direct first): a relay access whose network is no longer web-only keeps
// its grant and renews it while the engine connects directly, so an ended
// access stops it there too.

// pathCheckTimeout bounds one web-only check: its DNS lookups and the
// HTTPS request, whose own timeout is 10 seconds.
const pathCheckTimeout = 30 * time.Second

// pathOf is the grant file's path value for gr on the path onDirect
// decided: none for a direct access's grant, which never uses the relay.
func pathOf(gr relaygrant.Grant, onDirect bool) string {
	switch {
	case gr.Direct:
		return ""
	case onDirect:
		return PathDirect
	}
	return PathRelay
}

// unlinkReason is the grant file's reason for err, an unlink refusal.
func unlinkReason(err error) string {
	if errors.Is(err, ErrGrantTooOld) {
		return "GRANT_TOO_OLD"
	}
	return "GRANT_INVALID"
}

// unlinkError is the refusal a grant file's unlink reason stands for.
func unlinkError(reason string) error {
	if reason == "GRANT_TOO_OLD" {
		return ErrGrantTooOld
	}
	return ErrGrantInvalid
}

// StartPathCheck starts the web-only check of a relay grant's database on
// its own goroutine, at most once every pathMemo, one at a time, and
// returns a channel closed when it ends (nil when none started). Every
// attempt counts toward pathMemo, one that cannot tell included. The
// renewal loop calls it; a new connection only reads the path, so no dial
// waits on DNS or HTTPS. After a relay grant was unlinked it checks that
// grant's database, so status says when the relay path is needed again.
func (g *RelayGrants) StartPathCheck(ctx context.Context) <-chan struct{} {
	g.mu.Lock()
	check, now := g.webOnly, g.now()
	relay := g.token != "" && !g.grant.Direct
	lost := g.token == "" && g.unlinked != nil && g.unlinked.Relay
	if check == nil || g.checking || (!relay && !lost) || (!g.pathAt.IsZero() && now.Sub(g.pathAt) < pathMemo) {
		g.mu.Unlock()
		return nil
	}
	token, unlinked, host := g.token, g.unlinked, g.grant.Host
	if lost {
		host = unlinked.Host
	}
	g.checking, g.pathAt = true, now
	g.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		cctx, cancel := context.WithTimeout(ctx, pathCheckTimeout)
		defer cancel()
		web, ok := check(cctx, host)
		if ctx.Err() != nil {
			// The renewal loop ended (the engine stops or reloads): a new
			// instance owns the grant file now.
			g.mu.Lock()
			g.checking = false
			g.mu.Unlock()
			return
		}
		g.decidePath(token, unlinked, web, ok)
	}()
	return done
}

// decidePath applies a web-only check's result, taken for token (or the
// unlinked grant unlinked), unless the grant changed meanwhile. A check that
// cannot tell keeps the path. A change of path is kept in the grant file
// and builds the agent's pool anew; a change to the direct path clears the
// relay path's refusals that did not end the access (PLAN, GRANT_TOO_OLD,
// GRANT_INVALID, and the engine's own 7-day limit), which apply to the
// relay alone.
//
// It writes the grant file as every other writer does, holding stepTurn
// then mu; when a renewal, an adopt or a stop holds stepTurn, the result
// is dropped, and the next check comes after pathMemo.
func (g *RelayGrants) decidePath(token string, unlinked *relaygrant.Unlinked, web, ok bool) {
	select {
	case g.stepTurn <- struct{}{}:
	default:
		g.mu.Lock()
		g.checking = false
		g.mu.Unlock()
		return
	}
	defer func() { <-g.stepTurn }()
	g.mu.Lock()
	defer g.mu.Unlock()
	g.checking = false
	if !ok || g.token != token || (token == "" && g.unlinked != unlinked) {
		return
	}
	if token == "" {
		if unlinked.WebOnly == web {
			return
		}
		u := *unlinked
		u.WebOnly = web
		if err := g.file.Save(relaygrant.Stored{Unlinked: &u}); err != nil {
			g.log.Warn("keep the unlinked grant's network in the grant file", "err", err)
			return
		}
		g.unlinked = &u
		return
	}
	if g.onDirect != web {
		return
	}
	onDirect := !web
	var refused string
	if endsAccess(g.refused) {
		refused = refusedCode(g.refused)
	}
	if err := g.file.Save(relaygrant.Stored{Token: token, Refused: refused, Path: pathOf(g.grant, onDirect)}); err != nil {
		g.log.Warn("keep the path to the database in the grant file; the engine keeps the path it has", "err", err)
		return
	}
	g.onDirect = onDirect
	if onDirect && g.refused != nil && !endsAccess(g.refused) {
		g.refused, g.failures, g.retryAt = nil, 0, time.Time{}
	}
	g.log.Info("the database's network changed; the engine changes the path to it", "relay", web)
	if g.rebuild != nil {
		go g.rebuild()
	}
}
