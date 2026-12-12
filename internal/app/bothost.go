package app

import (
	"github.com/basaltdbhq/basaltdb/internal/core/bothostspec"
	"github.com/basaltdbhq/basaltdb/internal/platform/bothost"
	"github.com/basaltdbhq/basaltdb/internal/setup/out/trustdir"
)

// trust.d is read and written as the other hardened root files are: from
// the recognized bot computer's anchor (the engine's re-pin and the
// person's Yes write a pin there; every process reads its profiles).
func init() { trustdir.UseAnchor(func() string { return botHost().Anchor }) }

// botHostProcess is the recognized bot computer this process runs on
// (contract/setup.md, the bot computer section), asked through the Muse
// adapter.
var botHostProcess = bothost.NewProcess(bothost.New())

// botHost is the recognized bot computer this process runs on, or the zero
// Host.
func botHost() bothostspec.Host { return botHostProcess.Host() }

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
