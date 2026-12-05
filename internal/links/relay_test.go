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

var errNoAnswer = errors.New("no answer to the link registration")

// silentRelay is a page relay socket that swallows the first registrations
// it is given: each unanswered one drops the socket, as the Vault client
// does, and the next socket is READY when WaitConnected is called.
type silentRelay struct {
	mu        sync.Mutex
	connected bool
	silent    int // how many registrations go unanswered
	tokens    []channel.LinkToken
	waits     int
}

func (r *silentRelay) Connected() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.connected
}

func (r *silentRelay) Register(_ context.Context, token channel.LinkToken, _ time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.tokens = append(r.tokens, token)
	if len(r.tokens) <= r.silent {
		r.connected = false
		return errNoAnswer
	}
	return nil
}

func (r *silentRelay) WaitConnected(context.Context) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.waits++
	r.connected = true
	return true
}

func relayService(r LinkRelay) (*Service, *corelinks.Secrets) {
	secrets := corelinks.NewSecrets(time.Now, rand.Reader)
	core := Core{Log: slog.New(slog.DiscardHandler), PagesBase: corelinks.Portal}
	deps := &Deps{Links: secrets, Relay: r, VaultConflict: func(error) bool { return false }}
	return New(core, deps, nil, nil), secrets
}

func pageOf(base string, id uuid.UUID) string { return base + "/approvals/" + id.String() }

// A registration the silent socket swallowed drops it; the next socket
// takes a new link, so the person gets a short link that works, and the
// first link's token is revoked.
func TestRelayLinkRegistersAgainOnTheNextSocket(t *testing.T) {
	t.Parallel()
	r := &silentRelay{connected: true, silent: 1}
	s, secrets := relayService(r)
	id := uuid.Must(uuid.NewV7())

	link := s.RelayLink(context.Background(), pageOf, id, time.Now().Add(time.Hour))

	require.True(t, strings.HasPrefix(link, pageOf(corelinks.Portal, id)+"#"), link)
	require.Equal(t, 1, r.waits)
	require.Len(t, r.tokens, 2, "two registrations, each with its own token")
	require.NotEqual(t, r.tokens[0], r.tokens[1])
	_, first := secrets.Session(r.tokens[0])
	require.False(t, first, "the first link is revoked")
	_, second := secrets.Session(r.tokens[1])
	require.True(t, second)
}

// Only one retry: a second unanswered registration falls back to the
// long link, and neither short link stays live.
func TestRelayLinkFallsBackAfterASecondFailure(t *testing.T) {
	t.Parallel()
	r := &silentRelay{connected: true, silent: 2}
	s, secrets := relayService(r)
	id := uuid.Must(uuid.NewV7())

	require.Empty(t, s.RelayLink(context.Background(), pageOf, id, time.Now().Add(time.Hour)))
	require.Len(t, r.tokens, 2)
	require.Equal(t, 1, r.waits)
	require.Empty(t, secrets.Relay())
	require.False(t, secrets.HasRelay(id))
}

// A refusal on a socket that stays READY is not retried.
func TestRelayLinkDoesNotRetryARefusal(t *testing.T) {
	t.Parallel()
	r := &refusingRelay{}
	s, _ := relayService(r)
	require.Empty(t, s.RelayLink(context.Background(), pageOf, uuid.Must(uuid.NewV7()), time.Now().Add(time.Hour)))
	require.Equal(t, 1, r.registers)
	require.Zero(t, r.waits)
}

type refusingRelay struct{ registers, waits int }

func (*refusingRelay) Connected() bool { return true }

func (r *refusingRelay) Register(context.Context, channel.LinkToken, time.Time) error {
	r.registers++
	return errors.New("LINK_LIMIT")
}

func (r *refusingRelay) WaitConnected(context.Context) bool {
	r.waits++
	return true
}
