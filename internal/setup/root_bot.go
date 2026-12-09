package setup

import (
	"errors"
	"fmt"
	"path/filepath"
)

// RootBotUser is the OS user a bot that runs as root sets up as on a
// computer with no service manager (CONTRACT.md, Setup, A bot that runs as
// root). Its home is the engine folder beside the bot's own basalt binary,
// <dir of binary>/../basalt-engine, in the folder the bot's host keeps.
const RootBotUser = "basalt"

// cmdMCP is the basalt mcp command's name.
const cmdMCP = "mcp"

// RootBotStep is what a basalt command started as root does before
// anything else on a computer with no service manager.
type RootBotStep int

const (
	// RootBotNone: the command runs as today.
	RootBotNone RootBotStep = iota
	// RootBotBecome: make the engine folder and the RootBotUser when they
	// are missing, drop to it and run the command again from this binary.
	RootBotBecome
	// RootBotJoin: make the RootBotUser again when it is gone, drop to it
	// (its config exists in the engine folder) and run the command again
	// from this binary.
	RootBotJoin
)

// RootBotFacts are what PlanRootBot decides from: the process, the
// computer, the command line and the configs that exist.
type RootBotFacts struct {
	Euid int
	// ManagerRunning: systemd or launchd runs here (init's service mode
	// can install the engine's service).
	ManagerRunning bool
	// Command is the basalt command (init, mcp, ...).
	Command string
	// Remote, Remove and ConfigGiven are init's --remote, --remove and the
	// --config flag.
	Remote, Remove, ConfigGiven bool
	// SystemConfig: engine.json exists at the system path.
	SystemConfig bool
	// BotConfig: engine.json exists in the engine folder beside the
	// binary, owned by the folder's owner.
	BotConfig bool
}

// ErrRootBotSystemConfig is PlanRootBot's refusal when an earlier root
// setup left the system engine.json on a computer with no service manager.
var ErrRootBotSystemConfig = errors.New("system config left by an earlier root setup")

// ErrRootBotNotSetUp is PlanRootBot's refusal of basalt mcp as root on a
// computer with no service manager when the engine folder beside the
// binary holds no config.
var ErrRootBotNotSetUp = errors.New("this computer has no service manager, so a root bot's engine runs as OS user " + RootBotUser +
	" from the folder basalt-engine beside basalt's bin folder, and it holds no setup: run basalt init --remote as root first, " +
	"with the basalt binary installed in the folder your computer keeps")

// PlanRootBot is the first step of a command started as root on a computer
// with no service manager: init --remote sets up as the RootBotUser, and
// basalt mcp (and init --remove) run as it once its config exists; basalt
// mcp with no config there and no system config is refused. Root with a
// service manager, a --config path and every non-root process keep today's
// behavior.
func PlanRootBot(f RootBotFacts, systemConfig string) (RootBotStep, error) {
	if f.Euid != 0 || f.ManagerRunning || f.ConfigGiven {
		return RootBotNone, nil
	}
	switch {
	case f.Command == "init" && f.Remove:
		if f.BotConfig {
			return RootBotJoin, nil
		}
		return RootBotNone, nil
	case f.Command == "init" && f.Remote:
		if f.SystemConfig {
			return RootBotNone, fmt.Errorf("%w: %s exists, but this computer has no service manager, so root sets up as OS user %s instead. "+
				"Remove what the earlier root setup left (rm -rf %s) and run basalt init --remote again",
				ErrRootBotSystemConfig, systemConfig, RootBotUser, filepath.Dir(systemConfig))
		}
		return RootBotBecome, nil
	case f.Command == cmdMCP && f.BotConfig:
		return RootBotJoin, nil
	case f.Command == cmdMCP && !f.SystemConfig:
		return RootBotNone, ErrRootBotNotSetUp
	}
	return RootBotNone, nil
}
