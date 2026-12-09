package setupcli

import (
	"strings"

	"github.com/basaltdbhq/basaltdb/internal/setup"
)

// RootBotArgs fills the command line's part of setup.RootBotFacts from
// basalt's arguments (the command first).
func RootBotArgs(args []string) setup.RootBotFacts {
	if len(args) == 0 {
		return setup.RootBotFacts{}
	}
	rest := args[1:]
	return setup.RootBotFacts{Command: args[0], Remote: IsRemote(rest), Remove: hasFlag(rest, flagRemove), ConfigGiven: givesConfig(rest)}
}

// givesConfig reports whether args name a config path (--config).
func givesConfig(args []string) bool {
	for _, a := range args {
		if a == "--" {
			return false
		}
		n, _, _ := strings.Cut(strings.TrimLeft(a, "-"), "=")
		if strings.HasPrefix(a, "-") && n == "config" {
			return true
		}
	}
	return false
}
