package app

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"time"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/engine"
	"github.com/basaltdbhq/basaltdb/internal/platform/cli"
	"github.com/basaltdbhq/basaltdb/internal/platform/shim"
)

// basalt init --remote asks the running engine to check the access's role
// over the agent's socket (CONTRACT.md, Setup, basalt init --remote), and
// starts the engine for it as basalt mcp does when none answers.

// accessCheckTimeout bounds the engine's check: its own login, then the
// .pending one, each bounded by the engine, plus a margin.
const accessCheckTimeout = 45 * time.Second

// checkAccess is shim.CheckAccess as the CLI reads it, within
// accessCheckTimeout.
func checkAccess(ctx context.Context, socket, setupID string) (cli.AccessCheck, error) {
	ctx, cancel := context.WithTimeout(ctx, accessCheckTimeout)
	defer cancel()
	a, err := shim.CheckAccess(ctx, socket, setupID)
	return cli.AccessCheck(a), err
}

// startPoll is how often startEngine looks whether the socket answers.
const startPoll = 100 * time.Millisecond

// startEngine starts the engine of the config at configPath with basalt
// mcp's starter (same-user configs this OS user owns, never as root but on
// a recognized bot computer), and waits up to shim.DefaultStartWait for the
// agent's socket to answer.
// cli.ErrNoStart when the starter does not apply.
func startEngine(ctx context.Context, euid int, configPath, socket string, cfg *config.Config) error {
	exe, err := cli.ShimExecutable()
	if err != nil {
		return err
	}
	start, failure := engineCLIHost{}.EngineStarter(engine.EnginePath(configPath), socket, cfg, euid, exe, slog.New(slog.DiscardHandler))
	if start == nil {
		return cli.ErrNoStart
	}
	if err := start(ctx); err != nil {
		return err
	}
	deadline := time.Now().Add(shim.DefaultStartWait)
	for !socketAnswers(socket) {
		if time.Now().After(deadline) {
			if why := failure(); why != "" {
				return errors.New(why)
			}
			return fmt.Errorf("the engine did not answer on %s within %s", socket, shim.DefaultStartWait)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(startPoll):
		}
	}
	return nil
}

// socketAnswers reports whether something accepts a connection on socket.
func socketAnswers(socket string) bool {
	c, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}
