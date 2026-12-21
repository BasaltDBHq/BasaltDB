package app

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/config"
)

func TestConfigNeedsReload(t *testing.T) {
	t.Parallel()

	baseAgent := config.Agent{
		Name:   "demo_bot",
		OSUser: "box",
		Store:  config.Store{Kind: "POSTGRES", CredentialFile: "/tmp/demo_bot.url"},
	}
	baseCfg := config.Config{
		SocketDir: "/tmp/run",
		Agents:    []config.Agent{baseAgent},
	}

	t.Run("unchanged config does not reload", func(t *testing.T) {
		require.False(t, configNeedsReload(baseCfg, baseCfg))
	})

	t.Run("added agent reloads", func(t *testing.T) {
		next := baseCfg
		next.Agents = []config.Agent{
			baseAgent,
			{Name: "direct_test", OSUser: "box", Store: config.Store{Kind: "POSTGRES", CredentialFile: "/tmp/direct_test.url"}, Setup: &config.Setup{SetupID: "id-1", AwaitingAddress: true}},
		}
		require.True(t, configNeedsReload(baseCfg, next))
	})

	t.Run("removed agent reloads", func(t *testing.T) {
		two := baseCfg
		two.Agents = []config.Agent{
			baseAgent,
			{Name: "direct_test", OSUser: "box", Store: config.Store{Kind: "POSTGRES", CredentialFile: "/tmp/direct_test.url"}},
		}
		require.True(t, configNeedsReload(two, baseCfg))
	})

	t.Run("changed agent store or osUser reloads", func(t *testing.T) {
		next := baseCfg
		a := baseAgent
		a.Store.CredentialFile = "/tmp/other.url"
		next.Agents = []config.Agent{a}
		require.True(t, configNeedsReload(baseCfg, next))

		nextUser := baseCfg
		b := baseAgent
		b.OSUser = "other"
		nextUser.Agents = []config.Agent{b}
		require.True(t, configNeedsReload(baseCfg, nextUser))
	})

	t.Run("new or replaced setup reloads", func(t *testing.T) {
		withSetup := baseCfg
		a := baseAgent
		a.Setup = &config.Setup{SetupID: "setup-1", AwaitingAddress: true}
		withSetup.Agents = []config.Agent{a}
		require.True(t, configNeedsReload(baseCfg, withSetup))

		replaced := baseCfg
		b := baseAgent
		b.Setup = &config.Setup{SetupID: "setup-2", AwaitingAddress: true}
		replaced.Agents = []config.Agent{b}
		require.True(t, configNeedsReload(withSetup, replaced))

		require.True(t, configNeedsReload(withSetup, baseCfg))
	})

	t.Run("same setup ID with refused or addressInvalid flag does not reload", func(t *testing.T) {
		cur := baseCfg
		a := baseAgent
		a.Setup = &config.Setup{SetupID: "setup-1", AwaitingAddress: true}
		cur.Agents = []config.Agent{a}

		next := baseCfg
		b := baseAgent
		b.Setup = &config.Setup{SetupID: "setup-1", AwaitingAddress: true, Refused: true, AddressInvalid: true}
		next.Agents = []config.Agent{b}

		require.False(t, configNeedsReload(cur, next))
	})

	t.Run("plugin change or link drop does not reload", func(t *testing.T) {
		cur := baseCfg
		a := baseAgent
		a.Link = &config.Link{SetupID: "link-1"}
		cur.Agents = []config.Agent{a}

		next := baseCfg
		next.Plugins = []config.Plugin{{Name: "acme-ner"}}
		require.False(t, configNeedsReload(cur, next))
	})

	t.Run("added removal or changed socketDir reloads", func(t *testing.T) {
		withRemoval := baseCfg
		a := baseAgent
		a.Removal = &config.Removal{SetupID: "rm-1"}
		withRemoval.Agents = []config.Agent{a}
		require.True(t, configNeedsReload(baseCfg, withRemoval))

		moved := baseCfg
		moved.SocketDir = "/tmp/run2"
		require.True(t, configNeedsReload(baseCfg, moved))
	})
}

func TestWatchConfigWithReloadsOnceAndIgnoresErrors(t *testing.T) {
	t.Parallel()

	cur := config.Config{
		SocketDir: "/tmp/run",
		Agents:    []config.Agent{{Name: "demo_bot", OSUser: "box", Store: config.Store{Kind: "POSTGRES", CredentialFile: "/tmp/a.url"}}},
	}
	next := config.Config{
		SocketDir: "/tmp/run",
		Agents: []config.Agent{
			cur.Agents[0],
			{Name: "direct_test", OSUser: "box", Store: config.Store{Kind: "POSTGRES", CredentialFile: "/tmp/b.url"}},
		},
	}

	var calls atomic.Int32
	reloaded := make(chan struct{}, 2)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan struct{})
	go func() {
		defer close(done)
		watchConfigWith(ctx, cur, 5*time.Millisecond, func() (config.Config, []byte, error) {
			switch calls.Add(1) {
			case 1:
				return config.Config{}, nil, errors.New("transient read error")
			case 2:
				return cur, []byte("v1"), nil
			case 3:
				return config.Config{}, []byte("bad json"), errors.New("parse error")
			default:
				return next, []byte("v2"), nil
			}
		}, func() {
			reloaded <- struct{}{}
		}, slog.New(slog.DiscardHandler))
	}()

	select {
	case <-reloaded:
	case <-time.After(2 * time.Second):
		t.Fatal("expected watchConfigWith to trigger reload")
	}

	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("expected watchConfigWith to exit after triggering reload")
	}
	require.Empty(t, reloaded, "watchConfigWith should trigger reload only once")
}
