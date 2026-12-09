package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"runtime"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/platform/botuser"
	"github.com/basaltdbhq/basaltdb/internal/platform/cli"
	"github.com/basaltdbhq/basaltdb/internal/platform/osservice"
	"github.com/basaltdbhq/basaltdb/internal/setup"
	"github.com/basaltdbhq/basaltdb/internal/setup/in/setupcli"
)

// rootBotFirst runs before anything else of a command started as root on
// a computer with no service manager (CONTRACT.md, Setup, A bot that runs
// as root): init --remote sets up as the bot user, and basalt mcp runs as
// it. When the command runs as the bot user, the process is replaced and
// this never returns; it returns exit true with the code on an error, and
// false when the command goes on as today.
func rootBotFirst(ctx context.Context, args []string, stderr io.Writer) (code int, exit bool) {
	if os.Geteuid() != 0 {
		return 0, false
	}
	f := setupcli.RootBotArgs(args)
	f.Euid = os.Geteuid()
	f.ManagerRunning = osservice.ManagerRunning(osservice.OSSystem{}, runtime.GOOS)
	system := config.DefaultPath(runtime.GOOS)
	_, err := os.Lstat(system)
	f.SystemConfig = !errors.Is(err, fs.ErrNotExist)
	acct, found, err := botuser.Lookup(setup.RootBotUser)
	f.BotConfig = err == nil && found && botuser.HasConfig(acct)
	step, err := setup.PlanRootBot(f, system)
	switch {
	case err != nil:
		return cli.Fail(stderr, "init", err), true
	case step == setup.RootBotBecome:
		if acct, err = botuser.Ensure(ctx, setup.RootBotUser); err != nil {
			return cli.Fail(stderr, "init", err), true
		}
		fmt.Fprintf(stderr, "basalt: this computer has no service manager, so root sets up as OS user %s (home %s); "+
			"the agent's client may start the printed basalt mcp command as root: it runs as %s\n", acct.Name, acct.Home, acct.Name)
		return cli.Fail(stderr, "init", botuser.Become(acct, args, true)), true
	case step == setup.RootBotJoin:
		return cli.Fail(stderr, args[0], botuser.Become(acct, args, false)), true
	}
	return 0, false
}
