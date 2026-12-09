package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/platform/botuser"
	"github.com/basaltdbhq/basaltdb/internal/platform/cli"
	"github.com/basaltdbhq/basaltdb/internal/platform/osservice"
	"github.com/basaltdbhq/basaltdb/internal/setup"
	"github.com/basaltdbhq/basaltdb/internal/setup/in/setupcli"
)

// rootBotFirst runs before anything else of a command started as root on
// Linux (CONTRACT.md, Setup, A bot that runs as root): when no engine
// service is set up (neither the system config nor the service unit),
// init --remote sets up as the bot
// user in the engine folder beside this binary, and basalt mcp runs as it. When the command runs as
// the bot user, the process is replaced and this never returns; it returns
// exit true with the code on an error, and false when the command goes on
// as today.
func rootBotFirst(ctx context.Context, args []string, stderr io.Writer) (code int, exit bool) {
	if os.Geteuid() != 0 || runtime.GOOS != "linux" {
		return 0, false
	}
	f := setupcli.RootBotArgs(args)
	f.Euid = os.Geteuid()
	f.SystemConfig, f.ServiceUnit = serviceFacts(runtime.GOOS, pathExists)
	exe, exeErr := os.Executable()
	if exeErr == nil {
		exe, exeErr = filepath.EvalSymlinks(exe)
	}
	f.BotConfig = exeErr == nil && botuser.HasConfig(setup.RootBotUser, exe)
	step, err := setup.PlanRootBot(f)
	if err == nil && step != setup.RootBotNone {
		err = exeErr
	}
	if err != nil {
		return cli.Fail(stderr, f.Command, err), true
	}
	if step == setup.RootBotNone {
		return 0, false
	}
	acct, err := botuser.Prepare(ctx, setup.RootBotUser, exe, step == setup.RootBotBecome, stderr)
	if err != nil {
		return cli.Fail(stderr, f.Command, err), true
	}
	if step == setup.RootBotBecome {
		fmt.Fprintf(stderr, "basalt: no engine service is set up on this computer, so root sets up as OS user %s in %s, beside this binary; "+
			"the agent's client may start the printed basalt mcp command as root: it runs as %s\n", acct.Name, acct.Home, acct.Name)
	}
	return cli.Fail(stderr, f.Command, botuser.Become(acct, exe, args)), true
}

// serviceFacts reports whether the system config and the engine's service
// unit exist on goos. Only an entry that is not there counts as missing.
func serviceFacts(goos string, exists func(string) bool) (systemConfig, serviceUnit bool) {
	return exists(config.DefaultPath(goos)), exists(osservice.SystemdUnitPath)
}

// pathExists reports whether path has a file entry (Lstat): anything but
// "does not exist" counts as there.
func pathExists(path string) bool {
	_, err := os.Lstat(path)
	return !errors.Is(err, fs.ErrNotExist)
}
