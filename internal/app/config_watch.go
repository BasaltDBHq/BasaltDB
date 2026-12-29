package app

import (
	"bytes"
	"context"
	"log/slog"
	"os"
	"runtime"
	"time"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/engine"
)

// defaultConfigWatchTick is how often the running engine checks engine.json
// for added or changed accesses (for example basalt init --remote adding a
// second access while the engine serves the first).
const defaultConfigWatchTick = time.Second

// watchConfigForReload watches configPath and calls reload once when the
// config on disk changes in a way the running engine must reload to serve.
// It uses readEngineConfig (the same hardened read as engine start) and
// ignores unreadable, missing, or invalid configs so a mid-write file or
// self-removal never stops the running engine.
func watchConfigForReload(ctx context.Context, cur config.Config, configPath string, tick time.Duration, reload func(), log *slog.Logger) {
	if configPath == "" {
		return
	}
	if tick <= 0 {
		tick = defaultConfigWatchTick
	}
	watchConfigWith(ctx, cur, tick, func() (config.Config, []byte, error) {
		euid := os.Geteuid()
		next, raw, err := readEngineConfig(euid, configPath)
		if err != nil {
			return config.Config{}, raw, err
		}
		if euid == 0 {
			if err := engine.InBotEngineDir(euid, botHost(), engine.EnginePath(configPath), next, runtime.GOOS); err != nil {
				return config.Config{}, raw, err
			}
		}
		return next, raw, nil
	}, reload, log)
}

func watchConfigWith(ctx context.Context, cur config.Config, tick time.Duration, read func() (config.Config, []byte, error), reload func(), log *slog.Logger) {
	var lastRaw []byte
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			next, raw, err := read()
			if err != nil {
				if raw != nil {
					lastRaw = raw
				}
				continue
			}
			if lastRaw != nil && bytes.Equal(raw, lastRaw) {
				continue
			}
			lastRaw = raw
			if configNeedsReload(cur, next) {
				log.Info("engine config changed; reloading to serve updated accesses")
				reload()
				return
			}
		}
	}
}

// configNeedsReload reports whether next requires the running engine
// serving cur to stop between calls and serve next instead: an agent was
// added or removed, an agent's OS user, store, pending setup or pending
// removal changed, or the socket directory changed. Plugin changes are
// handled live by pluginWatch, and in-place updates to the same setup ID
// (refused / addressInvalid) or link drops do not need a reload.
func configNeedsReload(cur, next config.Config) bool {
	if cur.SocketDir != next.SocketDir {
		return true
	}
	if len(cur.Agents) != len(next.Agents) {
		return true
	}
	byName := make(map[string]config.Agent, len(cur.Agents))
	for _, a := range cur.Agents {
		byName[a.Name] = a
	}
	for _, b := range next.Agents {
		a, ok := byName[b.Name]
		if !ok || agentNeedsReload(a, b) {
			return true
		}
	}
	return false
}

func agentNeedsReload(cur, next config.Agent) bool {
	if cur.OSUser != next.OSUser || cur.Store != next.Store {
		return true
	}
	if setupIDOf(cur.Setup) != setupIDOf(next.Setup) {
		return true
	}
	return removalIDOf(cur.Removal) != removalIDOf(next.Removal)
}

func setupIDOf(s *config.Setup) string {
	if s == nil {
		return ""
	}
	return s.SetupID
}

func removalIDOf(r *config.Removal) string {
	if r == nil {
		return ""
	}
	return r.SetupID
}
