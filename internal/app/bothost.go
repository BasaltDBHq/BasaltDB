package app

import (
	"sync"

	"github.com/basaltdbhq/basaltdb/internal/core/bothostspec"
	"github.com/basaltdbhq/basaltdb/internal/platform/bothost"
)

// botHosts is the port a recognized bot computer is asked through.
var botHosts bothostspec.BotHosts = bothost.New()

// botHost is the recognized bot computer this process runs on (contract/setup.md,
// the bot computer section), or the zero Host. It is decided once,
// at the process's first ask, and kept for the life of the process: an
// upgraded binary no longer matches the running one, which a later ask
// would read as no recognized computer.
var botHost = sync.OnceValue(func() bothostspec.Host {
	h, _ := botHosts.Recognize()
	return h
})

// appShell is the shell's real host on this computer: its hardened root
// reads walk from a recognized computer's anchor.
func appShell() shell { return shell{host: botHost()} }

// appSetupHost is the setup commands' real host on this computer: its
// hardened root reads and writes walk from a recognized computer's anchor.
func appSetupHost() setupHost { return setupHost{host: botHost()} }
