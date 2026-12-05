package links

import (
	"context"
	"crypto/rand"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/channel"
	corelinks "github.com/basaltdbhq/basaltdb/internal/core/links"
)

var (
	// errSilent is a registration whose socket answered neither it nor a
	// ping, and was dropped; errEnded one whose socket ended meanwhile.
	// Both may be registered again on the next socket.
	errSilent = errors.New("no answer, nor to a ping: dropped")
	errEnded  = errors.New("not connected")
	// errSlow is a registration a live socket left unanswered.
	errSlow = errors.New("no answer to the link registration")
)

func retryable(err error) bool { return errors.Is(err, errSilent) || errors.Is(err, errEnded) }

// scriptedRelay answers each registration with the next of errs (nil is
// OK, and past the end every one is OK). A retryable answer drops the
// socket; WaitConnected brings the next one when reconnects is set.
type scriptedRelay struct {
	mu         sync.Mutex
	connected  bool
	reconnects bool
	errs       []error
	tokens     []channel.LinkToken
	waits      int
}

func (r *scriptedRelay) Connected() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.connected
}

func (r *scriptedRelay) Register(_ context.Context, token channel.LinkToken, _ time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tokens = append(r.tokens, token)
	if len(r.errs) == 0 {
		return nil
	}
	err := r.errs[0]
	r.errs = r.errs[1:]
	if retryable(err) {
		r.connected = false
	}
	return err
}

func (r *scriptedRelay) WaitConnected(context.Context) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.waits++
	if r.reconnects {
		r.connected = true
	}
	return r.connected
}

func relayService(r LinkRelay) (*Service, *corelinks.Secrets) {
	secrets := corelinks.NewSecrets(time.Now, rand.Reader)
	core := Core{Log: slog.New(slog.DiscardHandler), PagesBase: corelinks.Portal}
	deps := &Deps{Links: secrets, Relay: r, VaultConflict: func(error) bool { return false }, VaultRetry: retryable}
	return New(core, deps, nil, nil), secrets
}

func pageOf(base string, id uuid.UUID) string { return base + "/approvals/" + id.String() }

func relayLinkOf(t *testing.T, r *scriptedRelay) (string, uuid.UUID, *corelinks.Secrets) {
	t.Helper()
	s, secrets := relayService(r)
	id := uuid.Must(uuid.NewV7())
	return s.RelayLink(context.Background(), pageOf, id, time.Now().Add(time.Hour)), id, secrets
}

func requireShort(t *testing.T, link string, id uuid.UUID) {
	t.Helper()
	require.True(t, strings.HasPrefix(link, pageOf(corelinks.Portal, id)+"#"), link)
}

// A registration the silent socket swallowed drops it; the next socket
// takes a new link, so the person gets a short link that works, and the
// first link's token is revoked.
func TestRelayLinkRegistersAgainOnTheNextSocket(t *testing.T) {
	t.Parallel()
	r := &scriptedRelay{connected: true, reconnects: true, errs: []error{errSilent}}
	link, id, secrets := relayLinkOf(t, r)

	requireShort(t, link, id)
	require.Equal(t, 1, r.waits)
	require.Len(t, r.tokens, 2, "two registrations, each with its own token")
	require.NotEqual(t, r.tokens[0], r.tokens[1])
	_, first := secrets.Session(r.tokens[0])
	require.False(t, first, "the first link is revoked")
	_, second := secrets.Session(r.tokens[1])
	require.True(t, second)
}

// A registration whose socket ended meanwhile (another registration on it
// found it silent) is registered again on the next socket too.
func TestRelayLinkRetriesWhenTheSocketEndedMidRegistration(t *testing.T) {
	t.Parallel()
	r := &scriptedRelay{connected: true, reconnects: true, errs: []error{errEnded}}
	link, id, _ := relayLinkOf(t, r)
	requireShort(t, link, id)
	require.Len(t, r.tokens, 2)
}

// Only one retry: a second failure falls back to the long link, and
// neither short link stays live.
func TestRelayLinkFallsBackAfterASecondFailure(t *testing.T) {
	t.Parallel()
	r := &scriptedRelay{connected: true, reconnects: true, errs: []error{errSilent, errSilent}}
	link, id, secrets := relayLinkOf(t, r)

	require.Empty(t, link)
	require.Len(t, r.tokens, 2)
	require.Equal(t, 1, r.waits)
	require.Empty(t, secrets.Relay())
	require.False(t, secrets.HasRelay(id))
}

// A relay that does not come back within ReconnectWait gives the long link
// after one registration.
func TestRelayLinkGivesUpWhenTheRelayDoesNotReconnect(t *testing.T) {
	t.Parallel()
	r := &scriptedRelay{connected: true, errs: []error{errSilent}}
	link, id, secrets := relayLinkOf(t, r)
	require.Empty(t, link)
	require.Len(t, r.tokens, 1)
	require.Equal(t, 1, r.waits)
	require.False(t, secrets.HasRelay(id))
}

// A Vault that is slow but answers pings keeps its socket: no retry.
func TestRelayLinkDoesNotRetryASlowVault(t *testing.T) {
	t.Parallel()
	r := &scriptedRelay{connected: true, reconnects: true, errs: []error{errSlow}}
	link, id, secrets := relayLinkOf(t, r)
	require.Empty(t, link)
	require.Len(t, r.tokens, 1)
	require.Zero(t, r.waits)
	require.False(t, secrets.HasRelay(id))
}

// A refusal on a socket that stays READY is not retried.
func TestRelayLinkDoesNotRetryARefusal(t *testing.T) {
	t.Parallel()
	r := &scriptedRelay{connected: true, reconnects: true, errs: []error{errors.New("LINK_LIMIT")}}
	link, _, _ := relayLinkOf(t, r)
	require.Empty(t, link)
	require.Len(t, r.tokens, 1)
	require.Zero(t, r.waits)
}

// A link asked for while the client dials again waits for READY and is
// short.
func TestRelayLinkWaitsWhileTheRelayRedials(t *testing.T) {
	t.Parallel()
	r := &scriptedRelay{reconnects: true}
	link, id, _ := relayLinkOf(t, r)
	requireShort(t, link, id)
	require.Equal(t, 1, r.waits)
	require.Len(t, r.tokens, 1)
}

// With the Vault off or unreachable, WaitConnected is false at once: the
// long link, and no secret issued.
func TestRelayLinkWithNoRelayIssuesNothing(t *testing.T) {
	t.Parallel()
	r := &scriptedRelay{}
	link, _, secrets := relayLinkOf(t, r)
	require.Empty(t, link)
	require.Empty(t, r.tokens)
	require.Empty(t, secrets.Relay())
}
