package setup

import "errors"

// RootBotUser is the OS user a bot that runs as root sets up as when no
// engine service is set up on its computer (CONTRACT.md, Setup, A bot that
// runs as root). Its home is the engine folder beside the bot's own basalt
// binary, <dir of binary>/../basalt-engine, in the folder the bot's host
// keeps.
const RootBotUser = "basalt"

// cmdMCP is the basalt mcp command's name.
const cmdMCP = "mcp"

// RootBotStep is what a basalt command started as root does before
// anything else.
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
// command line and the configs that exist.
type RootBotFacts struct {
	Euid int
	// Command is the basalt command (init, mcp, ...).
	Command string
	// Remote, Remove and ConfigGiven are init's --remote, --remove and the
	// --config flag.
	Remote, Remove, ConfigGiven bool
	// SystemConfig: engine.json exists at the system path.
	SystemConfig bool
	// ServiceUnit: the engine's service unit file, which basalt service
	// install writes, exists.
	ServiceUnit bool
	// BotConfig: engine.json exists in the engine folder beside the
	// binary, owned by the folder's owner.
	BotConfig bool
}

// ErrRootBotNotSetUp is PlanRootBot's refusal of basalt mcp as root when
// the engine folder beside the binary holds no config and no engine service
// is set up.
var ErrRootBotNotSetUp = errors.New("nothing is set up here: no engine service, and no setup in the folder basalt-engine beside basalt's bin folder, " +
	"where a root bot's engine runs as OS user " + RootBotUser + ". Run basalt init --remote as root first, " +
	"with the basalt binary installed in the folder your computer keeps")

// serviceSetUp reports whether an engine service is set up here: the
// system config or the service unit exists.
func (f RootBotFacts) serviceSetUp() bool { return f.SystemConfig || f.ServiceUnit }

// PlanRootBot is the first step of a command started as root. When no
// engine service is set up (neither the system config nor the service unit
// exists), init --remote sets up as the RootBotUser, whether or not a
// service manager runs. basalt mcp (and init --remove) run as it once its
// config exists beside the binary; basalt mcp with no config there and no
// service set up is refused. Root with a service set up, a --config path
// and every non-root process keep today's behavior.
func PlanRootBot(f RootBotFacts) (RootBotStep, error) {
	if f.Euid != 0 || f.ConfigGiven {
		return RootBotNone, nil
	}
	switch {
	case f.Command == "init" && f.Remove:
		if f.BotConfig {
			return RootBotJoin, nil
		}
		return RootBotNone, nil
	case f.Command == "init" && f.Remote:
		if f.serviceSetUp() {
			return RootBotNone, nil
		}
		return RootBotBecome, nil
	case f.Command == cmdMCP && f.BotConfig:
		return RootBotJoin, nil
	case f.Command == cmdMCP && !f.serviceSetUp():
		return RootBotNone, ErrRootBotNotSetUp
	}
	return RootBotNone, nil
}
