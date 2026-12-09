package app

import (
	"bufio"
	"context"
	"crypto/rand"
	"os"
	"runtime"
	"time"

	"golang.org/x/term"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/handoff"
	"github.com/basaltdbhq/basaltdb/internal/handoff/in/handoffcli"
	"github.com/basaltdbhq/basaltdb/internal/handoff/out/handoffnet"
	"github.com/basaltdbhq/basaltdb/internal/lib/sysdns"
	"github.com/basaltdbhq/basaltdb/internal/platform/cli"
)

// Environment variables the CLI reads.
// newIO is the CLI shell over the real machine, for a command line on std.
func newIO(ctx context.Context, std cli.Stdio, getenv func(string) string) *cli.IO {
	sh := appShell()
	c := &cli.IO{
		Ctx: ctx, Stdin: bufio.NewReader(std.In), Stdout: std.Out, Stderr: std.Err,
		Getenv: getenv, Now: time.Now, Rand: rand.Reader, Goos: runtime.GOOS, Host: osHost{},
		Shell: sh,
		AgentLogin: func(ctx context.Context, dsn string) (cli.AgentConn, error) {
			return handoffcli.LoginAsAgent(ctx, sh, pgErrors{}, dsn)
		},
		Dial: func(ctx context.Context, dsn string) (cli.Conn, error) {
			return cli.Connect(ctx, sh, dsn)
		},
		FetchChain: cli.FetchChain,
		WebOnly: func(ctx context.Context) bool {
			return handoff.WebOnly{Resolver: sysdns.Resolver{}, HTTPS: handoffnet.HTTPSHead}.Check(ctx, "")
		},
		Width:       func() int { return cli.TerminalWidth(std.Out) },
		CheckAccess: checkAccess,
	}
	c.StartEngine = func(ctx context.Context, configPath, socket string, cfg *config.Config) error {
		return startEngine(ctx, c.Host.Euid(), configPath, socket, cfg)
	}
	c.Probe = probeLogin(c)
	stdin := std.In
	if f, ok := stdin.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		c.Terminal = f
		c.Interactive = true
	}
	return c
}
