package vault_test

import (
	"context"
	"crypto/rand"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"
	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/channel"
	"github.com/basaltdbhq/basaltdb/internal/platform/vault"
	"github.com/basaltdbhq/basaltdb/internal/platform/vault/vaulttest"
)

// A socket that went silent (the engine's computer paused and the network
// dropped the socket without a close) looks connected until the pings give
// up: up to 30 seconds to the next ping and 90 more without a pong, while a
// registration waits 5. silentVault is a fake Vault whose sockets go silent
// on demand: registrations get no answer and pings no pong.
type silentVault struct {
	v          *vaulttest.Vault
	engineID   string
	challenges atomic.Int64
	silent     atomic.Bool

	mu     sync.Mutex
	frames []string
}

func newSilentVault(t *testing.T, keys vault.Keys) *silentVault {
	t.Helper()
	sv := &silentVault{engineID: keys.EngineID()}
	sv.v = vaulttest.New(vaulttest.Options{
		OnRegister: func(string, vaulttest.RegisterLink) vaulttest.Verdict {
			return vaulttest.Verdict{Drop: sv.silent.Load()}
		},
		OnUnregister: func(string, vaulttest.UnregisterLink) vaulttest.Verdict {
			return vaulttest.Verdict{Drop: sv.silent.Load()}
		},
		Challenge: func() [vaulttest.ChallengeLen]byte {
			sv.challenges.Add(1)
			var c [vaulttest.ChallengeLen]byte
			_, _ = rand.Read(c[:])
			return c
		},
		OnEngineMessage: func(_ string, typ websocket.MessageType, data []byte) {
			if typ == websocket.MessageText {
				sv.mu.Lock()
				sv.frames = append(sv.frames, string(data))
				sv.mu.Unlock()
			}
		},
	})
	t.Cleanup(sv.v.Close)
	return sv
}

func (sv *silentVault) quiet(on bool) {
	sv.silent.Store(on)
	sv.v.SuppressPongs(sv.engineID, on)
}

// count is how many control messages the engine sent that contain all of parts.
func (sv *silentVault) count(parts ...string) int {
	sv.mu.Lock()
	defer sv.mu.Unlock()
	n := 0
	for _, f := range sv.frames {
		all := true
		for _, p := range parts {
			all = all && strings.Contains(f, p)
		}
		if all {
			n++
		}
	}
	return n
}

// silentOptions: pings an hour apart, so only a registration finds a socket silent.
func silentOptions(sv *silentVault, keys vault.Keys) vault.Options {
	opts := fastOptions(sv.v.URL(), keys)
	opts.RegisterTimeout = 100 * time.Millisecond
	opts.SilentCheckTimeout = 50 * time.Millisecond
	// A socket that lived BackoffMax resets the backoff: longer than these
	// sockets live.
	opts.BackoffMax = 10 * time.Second
	return opts
}

func waitConnected(t *testing.T, c *vault.Client) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), waitFor)
	defer cancel()
	require.True(t, c.WaitConnected(ctx))
}

// A registration that a silent socket leaves unanswered, and a ping after
// it, drop that socket at once: the engine dials again, the next link
// registers on a socket that answers, and the token the silent socket may
// have bound is unregistered after the next READY.
func TestAnUnansweredRegistrationDialsAgain(t *testing.T) {
	t.Parallel()
	keys := newKeys(t)
	sv := newSilentVault(t, keys)
	c := connected(t, silentOptions(sv, keys))

	sv.quiet(true)
	lost := newToken(t)
	err := c.Register(context.Background(), lost, time.Now().Add(time.Hour))
	require.ErrorIs(t, err, vault.ErrSilent)
	require.ErrorIs(t, err, vault.ErrNoAnswer)
	require.True(t, vault.Retryable(err))
	require.False(t, c.Connected(), "the silent socket is dropped at once")
	sv.quiet(false)

	waitConnected(t, c)
	require.GreaterOrEqual(t, sv.challenges.Load(), int64(2))
	tok := newToken(t)
	require.NoError(t, c.Register(context.Background(), tok, time.Now().Add(time.Hour)))
	require.Equal(t, keys.EngineID(), owner(sv.v, tok))
	require.Eventually(t, func() bool { return sv.count(`"UNREGISTER_LINK"`, lost.Wire()) == 1 }, waitFor, tick,
		"the abandoned token is unregistered on the next socket")
}

// A Vault that is slow but answers the ping keeps its socket: ErrNoAnswer,
// not retryable, and no redial.
func TestASlowVaultKeepsItsSocket(t *testing.T) {
	t.Parallel()
	keys := newKeys(t)
	sv := newSilentVault(t, keys)
	opts := silentOptions(sv, keys)
	// Room for the pong on a loaded runner: the check returns as soon as it comes.
	opts.SilentCheckTimeout = 2 * time.Second
	c := connected(t, opts)

	sv.silent.Store(true) // registrations go unanswered; pongs still come
	err := c.Register(context.Background(), newToken(t), time.Now().Add(time.Hour))
	require.ErrorIs(t, err, vault.ErrNoAnswer)
	require.NotErrorIs(t, err, vault.ErrSilent)
	require.False(t, vault.Retryable(err))
	require.True(t, c.Connected())
	require.Never(t, func() bool { return sv.challenges.Load() > 1 }, 100*time.Millisecond, tick)
}

// A caller that gives up leaves the socket READY: that says nothing of it.
func TestACancelledRegistrationKeepsTheSocket(t *testing.T) {
	t.Parallel()
	keys := newKeys(t)
	sv := newSilentVault(t, keys)
	opts := silentOptions(sv, keys)
	opts.RegisterTimeout = time.Minute
	c := connected(t, opts)

	sv.quiet(true)
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	err := c.Register(ctx, newToken(t), time.Now().Add(time.Hour))
	require.ErrorIs(t, err, context.DeadlineExceeded)
	require.True(t, c.Connected())
	require.Equal(t, int64(1), sv.challenges.Load())
}

// A second registration waiting on the same silent socket ends with
// ErrNotConnected when the first one drops it, and may be retried.
func TestASecondRegistrationOnADroppedSocketIsRetryable(t *testing.T) {
	t.Parallel()
	keys := newKeys(t)
	sv := newSilentVault(t, keys)
	opts := silentOptions(sv, keys)
	opts.RegisterTimeout = 300 * time.Millisecond
	opts.SilentCheckTimeout = 20 * time.Millisecond
	c := connected(t, opts)

	sv.quiet(true)
	one, two := newToken(t), newToken(t)
	first := make(chan error, 1)
	go func() { first <- c.Register(context.Background(), one, time.Now().Add(time.Hour)) }()
	time.Sleep(150 * time.Millisecond)
	err := c.Register(context.Background(), two, time.Now().Add(time.Hour))
	require.ErrorIs(t, <-first, vault.ErrSilent)
	require.ErrorIs(t, err, vault.ErrNotConnected)
	require.True(t, vault.Retryable(err))

	// Both may have landed: both are unregistered after the next READY.
	sv.quiet(false)
	for _, tok := range []channel.LinkToken{one, two} {
		require.Eventually(t, func() bool { return sv.count(`"UNREGISTER_LINK"`, tok.Wire()) == 1 }, waitFor, tick)
	}
}

// A socket that answered something proved alive: when a later pause drops
// it for silence, the backoff starts again from the bottom. Otherwise a
// computer that pauses now and then would see the backoff grow from pause
// to pause until the redial missed the link's wait.
func TestAHeardSocketResetsTheBackoff(t *testing.T) {
	t.Parallel()
	keys := newKeys(t)
	sv := newSilentVault(t, keys)
	var j jitterLog
	opts := silentOptions(sv, keys)
	opts.Jitter = j.jitter
	c := connected(t, opts)

	sv.quiet(true)
	require.ErrorIs(t, c.Register(context.Background(), newToken(t), time.Now().Add(time.Hour)), vault.ErrSilent)
	sv.quiet(false)
	waitConnected(t, c)
	require.NoError(t, c.Register(context.Background(), newToken(t), time.Now().Add(time.Hour)), "a healthy socket")
	sv.quiet(true)
	require.ErrorIs(t, c.Register(context.Background(), newToken(t), time.Now().Add(time.Hour)), vault.ErrSilent)
	sv.quiet(false)
	waitConnected(t, c)
	require.Equal(t, []time.Duration{opts.BackoffMin, opts.BackoffMin}, j.get())
}

// mutableLinks are live links a test changes.
type mutableLinks struct {
	mu    sync.Mutex
	links []vault.Link
}

func (l *mutableLinks) Live() []vault.Link {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]vault.Link(nil), l.links...)
}

func (l *mutableLinks) Conflict(channel.LinkToken) {}

func (l *mutableLinks) set(links ...vault.Link) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.links = links
}

// An abandoned token that is live again is registered again, not
// unregistered, and kept: once it is revoked, a later READY unregisters it.
func TestALiveAbandonedTokenIsUnregisteredOnceRevoked(t *testing.T) {
	t.Parallel()
	keys := newKeys(t)
	sv := newSilentVault(t, keys)
	tok := newToken(t)
	live := &mutableLinks{}
	live.set(vault.Link{Token: tok, ExpiresAt: time.Now().Add(time.Hour)})
	opts := silentOptions(sv, keys)
	opts.Links = live
	c := connected(t, opts)
	require.Eventually(t, func() bool { return owner(sv.v, tok) == keys.EngineID() }, waitFor, tick)

	sv.quiet(true)
	require.ErrorIs(t, c.Register(context.Background(), tok, time.Now().Add(time.Hour)), vault.ErrSilent)
	sv.quiet(false)
	waitConnected(t, c)
	require.Never(t, func() bool { return sv.count(`"UNREGISTER_LINK"`, tok.Wire()) > 0 }, 100*time.Millisecond, tick,
		"a live link is not unregistered")

	live.set()
	sv.v.DisconnectEngine(keys.EngineID(), vaulttest.CloseNormal)
	require.Eventually(t, func() bool { return sv.count(`"UNREGISTER_LINK"`, tok.Wire()) == 1 }, waitFor, tick,
		"once revoked, the next READY unregisters it")
}

// A socket dropped for silence does not reset the backoff, as REPLACED
// does not: a Vault that keeps failing is not redialed in a storm.
func TestASilentDropDoesNotResetTheBackoff(t *testing.T) {
	t.Parallel()
	keys := newKeys(t)
	sv := newSilentVault(t, keys)
	var j jitterLog
	opts := silentOptions(sv, keys)
	opts.Jitter = j.jitter
	c := connected(t, opts)

	sv.quiet(true)
	for range 2 {
		waitConnected(t, c)
		require.ErrorIs(t, c.Register(context.Background(), newToken(t), time.Now().Add(time.Hour)), vault.ErrSilent)
	}
	sv.quiet(false)
	waitConnected(t, c)
	require.Equal(t, []time.Duration{opts.BackoffMin, 2 * opts.BackoffMin}, j.get())
}

// WaitConnected is false at once while the client is not running, and
// when its context ends.
func TestWaitConnectedWithNoSocket(t *testing.T) {
	t.Parallel()
	c := newClient(t, fastOptions("ws://127.0.0.1:1", newKeys(t)))
	start := time.Now()
	require.False(t, c.WaitConnected(context.Background()), "not running")
	require.Less(t, time.Since(start), time.Second)

	run(t, c)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Millisecond)
	defer cancel()
	require.False(t, c.WaitConnected(ctx), "dialing a Vault that is not there")
}
