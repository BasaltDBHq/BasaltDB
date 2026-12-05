package links

import (
	"context"
	"time"

	"github.com/google/uuid"

	"github.com/basaltdbhq/basaltdb/internal/core/channel"
	"github.com/basaltdbhq/basaltdb/internal/core/links"
)

// ReconnectWait bounds how long RelayLink waits for the next READY socket
// after the socket a registration went to was dropped.
const ReconnectWait = 10 * time.Second

// RelayLink is a new portal short link over the Vault (CONTRACT.md, Page relay
// channel), or "" to fall back. Only while the socket is READY: the engine
// issues the link's secret, registers the token derived from it (never the
// secret or its psk) and waits up to vault.RegisterTimeout for OK. With no
// socket, an ERROR or no answer, the new link is revoked and never handed
// over, and the caller falls back (CONTRACT.md: the short link is not
// issued). Issuing revokes the item's earlier link, whose token the link
// store's OnDrop unregisters; so does revoking this one.
//
// When the registration's socket was dropped meanwhile (it gave no answer,
// so the engine dials again, or it ended), RelayLink waits up to
// ReconnectWait for the next READY socket and tries once more with a new
// secret, so a socket that went silent while the computer was paused does
// not cost the person a link they can sign.
func (dc *Service) RelayLink(ctx context.Context, page func(string, uuid.UUID) string, id uuid.UUID, expires time.Time) string {
	if !dc.deps.Relay.Connected() {
		return ""
	}
	link, retry := dc.relayLink(ctx, page, id, expires)
	if !retry {
		return link
	}
	wctx, cancel := context.WithTimeout(ctx, ReconnectWait)
	defer cancel()
	if !dc.deps.Relay.WaitConnected(wctx) {
		dc.core.Log.Warn("the page relay did not reconnect in time; handing over the long link", "id", id)
		return ""
	}
	link, _ = dc.relayLink(ctx, page, id, expires)
	return link
}

// relayLink is one attempt of RelayLink on the socket READY now. retry
// reports a registration that failed because its socket was dropped, while
// ctx goes on: the next socket may take the link.
func (dc *Service) relayLink(ctx context.Context, page func(string, uuid.UUID) string, id uuid.UUID, expires time.Time) (link string, retry bool) {
	secret, token, err := dc.deps.Links.IssueRelay(id, expires)
	if err != nil {
		dc.core.Log.Error("issue a portal short link; handing over the long link", "id", id, "err", err)
		return "", false
	}
	err = dc.deps.Relay.Register(ctx, token, expires)
	if err == nil {
		return links.WithSecret(page(dc.core.PagesBase, id), secret), false
	}
	msg := "the Vault did not register the short link; handing over the long link"
	var rerr error
	switch {
	case dc.deps.VaultConflict(err):
		// VC-42: another engine holds this token. The link is revoked, and
		// the item's next link has a new secret whose token nobody else
		// knows. No UNREGISTER: the token is not this engine's.
		msg = "another engine registered this link's token at the Vault; the link is revoked and the long link handed over"
		_, rerr = dc.deps.Links.RevokeToken(token)
	default:
		// The registration may still land late: revoking unregisters it.
		rerr = dc.deps.Links.Revoke(id, token)
		if ctx.Err() == nil && !dc.deps.Relay.Connected() {
			msg = "the Vault did not register the short link; registering a new one on the next page relay socket"
			retry = true
		}
	}
	if rerr != nil {
		dc.core.Log.Error("revoke an unregistered short link", "id", id, "err", rerr)
	}
	dc.core.Log.Warn(msg, "id", id, "err", err)
	return "", retry
}

// ShortLinked reports whether the person holds a short link to item id that
// still works: the engine serves its own pages, or the item has a live
// portal short link the relay carries. A result that issues no new link then
// points back to that link, never to the long one.
func (dc *Service) ShortLinked(id uuid.UUID) bool {
	return dc.core.PagesOrigin != "" || (dc.deps.Links != nil && dc.deps.Links.HasRelay(id))
}

// NoRelay is LinkRelay with the Vault off: never connected.
type NoRelay struct{ NotConnected error }

func (NoRelay) Connected() bool { return false }

func (r NoRelay) Register(context.Context, channel.LinkToken, time.Time) error {
	return r.NotConnected
}

// WaitConnected is false: there is no socket to wait for.
func (NoRelay) WaitConnected(context.Context) bool { return false }
