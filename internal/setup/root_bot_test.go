package setup_test

import (
	"errors"
	"testing"

	"github.com/basaltdbhq/basaltdb/internal/setup"
)

// The trigger is the system config, not a service manager: PlanRootBot has
// no fact about one, so root on a computer that runs systemd with no
// service set up takes the root-bot path too.
func TestPlanRootBot(t *testing.T) {
	root := setup.RootBotFacts{Euid: 0, Command: "init", Remote: true}
	cases := []struct {
		name string
		edit func(*setup.RootBotFacts)
		want setup.RootBotStep
	}{
		{"root, neither system config nor unit (systemd running or not), init --remote", func(*setup.RootBotFacts) {}, setup.RootBotBecome},
		{"again, with the user's config", func(f *setup.RootBotFacts) { f.BotConfig = true }, setup.RootBotBecome},
		{"root with a system config: service mode", func(f *setup.RootBotFacts) { f.SystemConfig = true }, setup.RootBotNone},
		{"root with only the service unit: service mode", func(f *setup.RootBotFacts) { f.ServiceUnit = true }, setup.RootBotNone},
		{"root with the system config and the unit", func(f *setup.RootBotFacts) { f.SystemConfig = true; f.ServiceUnit = true }, setup.RootBotNone},
		{"root with a system config and the user's config", func(f *setup.RootBotFacts) { f.SystemConfig = true; f.BotConfig = true }, setup.RootBotNone},
		{"not root", func(f *setup.RootBotFacts) { f.Euid = 1000 }, setup.RootBotNone},
		{"not root, mcp", func(f *setup.RootBotFacts) { f.Euid = 1000; f.Command = "mcp"; f.BotConfig = true }, setup.RootBotNone},
		{"a --config path", func(f *setup.RootBotFacts) { f.ConfigGiven = true }, setup.RootBotNone},
		{"local init", func(f *setup.RootBotFacts) { f.Remote = false }, setup.RootBotNone},
		{"mcp with the user's config", func(f *setup.RootBotFacts) { f.Command = "mcp"; f.Remote = false; f.BotConfig = true }, setup.RootBotJoin},
		{"mcp with the user's config and a system config", func(f *setup.RootBotFacts) {
			f.Command = "mcp"
			f.Remote = false
			f.BotConfig = true
			f.SystemConfig = true
		}, setup.RootBotJoin},
		{"mcp without it, with only the service unit", func(f *setup.RootBotFacts) { f.Command = "mcp"; f.Remote = false; f.ServiceUnit = true }, setup.RootBotNone},
		{"mcp without it, with a system config", func(f *setup.RootBotFacts) { f.Command = "mcp"; f.Remote = false; f.SystemConfig = true }, setup.RootBotNone},
		{"init --remove with the user's config", func(f *setup.RootBotFacts) { f.Remote = false; f.Remove = true; f.BotConfig = true }, setup.RootBotJoin},
		{"init --remote --remove with it", func(f *setup.RootBotFacts) { f.Remove = true; f.BotConfig = true }, setup.RootBotJoin},
		{"init --remote --remove without it", func(f *setup.RootBotFacts) { f.Remove = true }, setup.RootBotNone},
		{"the engine command", func(f *setup.RootBotFacts) { f.Command = "engine"; f.BotConfig = true }, setup.RootBotNone},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := root
			c.edit(&f)
			got, err := setup.PlanRootBot(f)
			if err != nil || got != c.want {
				t.Fatalf("PlanRootBot = %v, %v; want %v", got, err, c.want)
			}
		})
	}
}

func TestPlanRootBotRefusesMCPWithoutASetup(t *testing.T) {
	_, err := setup.PlanRootBot(setup.RootBotFacts{Command: "mcp"})
	if !errors.Is(err, setup.ErrRootBotNotSetUp) {
		t.Fatalf("err = %v, want ErrRootBotNotSetUp", err)
	}
}
