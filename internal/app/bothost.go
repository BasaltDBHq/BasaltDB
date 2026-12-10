package app

import (
	"sync"

	"github.com/basaltdbhq/basaltdb/internal/core/bothostspec"
	"github.com/basaltdbhq/basaltdb/internal/platform/bothost"
)

// botHostAdapter is a bot computer adapter: the port, and why a computer
// is not one, which basalt init --remote acts on.
type botHostAdapter interface {
	bothostspec.BotHosts
	Check() (bothostspec.Host, error)
}

// botHosts is the adapter a recognized bot computer is asked through.
var botHosts botHostAdapter = bothost.New()

// botHostState is the recognized bot computer this process runs on
// (contract/setup.md, the bot computer section), or the zero Host. It is
// decided at the process's first ask and kept for the life of the process:
// an upgraded binary no longer matches the running one, which a later ask
// would read as no recognized computer. Only basalt init --remote changes
// it, when its own repairs made the computer one (checkBotHost).
var botHostState struct {
	sync.Mutex
	asked bool
	host  bothostspec.Host
}

// botHost is the recognized bot computer this process runs on, or the zero
// Host.
func botHost() bothostspec.Host {
	botHostState.Lock()
	defer botHostState.Unlock()
	if !botHostState.asked {
		botHostState.host, _ = botHosts.Recognize()
		botHostState.asked = true
	}
	return botHostState.host
}

// checkBotHost is the adapter's Check. A recognized host becomes this
// process's from then on: init made the computer one after the process's
// first ask (a fresh bot computer has no engine folder yet).
func checkBotHost() (bothostspec.Host, error) {
	h, err := botHosts.Check()
	if err == nil {
		botHostState.Lock()
		botHostState.host, botHostState.asked = h, true
		botHostState.Unlock()
	}
	return h, err
}

// botHostRef reads the recognized bot computer when a hardened root read
// or write runs, not when its host is made: init may make the computer one
// in between. A nil botHostRef is no recognized computer.
type botHostRef func() bothostspec.Host

// anchor is where the hardened root walk starts below: the recognized
// computer's anchor, "" for none (the walk from /).
func (f botHostRef) anchor() string {
	if f == nil {
		return ""
	}
	return f().Anchor
}

// appShell is the shell's real host on this computer: its hardened root
// reads walk from a recognized computer's anchor.
func appShell() shell { return shell{host: botHost} }

// appSetupHost is the setup commands' real host on this computer: its
// hardened root reads and writes walk from a recognized computer's anchor.
func appSetupHost() setupHost { return setupHost{host: botHost} }
