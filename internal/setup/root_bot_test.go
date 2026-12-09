package setup_test

import (
	"errors"
	"testing"

	"github.com/basaltdbhq/basaltdb/internal/setup"
)

func TestPlanRootBot(t *testing.T) {
	root := setup.RootBotFacts{Euid: 0, Command: "init", Remote: true}
	cases := []struct {
		name string
		edit func(*setup.RootBotFacts)
		want setup.RootBotStep
	}{
		{"root, no service manager, init --remote", func(*setup.RootBotFacts) {}, setup.RootBotBecome},
		{"again, with the user's config", func(f *setup.RootBotFacts) { f.BotConfig = true }, setup.RootBotBecome},
		{"root with a service manager", func(f *setup.RootBotFacts) { f.ManagerRunning = true }, setup.RootBotNone},
		{"not root", func(f *setup.RootBotFacts) { f.Euid = 1000 }, setup.RootBotNone},
		{"not root, no service manager, mcp", func(f *setup.RootBotFacts) { f.Euid = 1000; f.Command = "mcp"; f.BotConfig = true }, setup.RootBotNone},
		{"a --config path", func(f *setup.RootBotFacts) { f.ConfigGiven = true }, setup.RootBotNone},
		{"local init", func(f *setup.RootBotFacts) { f.Remote = false }, setup.RootBotNone},
		{"mcp with the user's config", func(f *setup.RootBotFacts) { f.Command = "mcp"; f.Remote = false; f.BotConfig = true }, setup.RootBotJoin},
		{"mcp without it, with a system config", func(f *setup.RootBotFacts) { f.Command = "mcp"; f.Remote = false; f.SystemConfig = true }, setup.RootBotNone},
		{"mcp with a service manager", func(f *setup.RootBotFacts) { f.Command = "mcp"; f.ManagerRunning = true; f.BotConfig = true }, setup.RootBotNone},
		{"init --remove with the user's config", func(f *setup.RootBotFacts) { f.Remote = false; f.Remove = true; f.BotConfig = true }, setup.RootBotJoin},
		{"init --remote --remove with it", func(f *setup.RootBotFacts) { f.Remove = true; f.BotConfig = true }, setup.RootBotJoin},
		{"init --remote --remove without it", func(f *setup.RootBotFacts) { f.Remove = true }, setup.RootBotNone},
		{"the engine command", func(f *setup.RootBotFacts) { f.Command = "engine"; f.BotConfig = true }, setup.RootBotNone},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := root
			c.edit(&f)
			got, err := setup.PlanRootBot(f, "/etc/basalt/engine.json")
			if err != nil || got != c.want {
				t.Fatalf("PlanRootBot = %v, %v; want %v", got, err, c.want)
			}
		})
	}
}

func TestPlanRootBotRefusesMCPWithoutASetup(t *testing.T) {
	_, err := setup.PlanRootBot(setup.RootBotFacts{Command: "mcp"}, "/etc/basalt/engine.json")
	if !errors.Is(err, setup.ErrRootBotNotSetUp) {
		t.Fatalf("err = %v, want ErrRootBotNotSetUp", err)
	}
}

func TestPlanRootBotRefusesALeftSystemConfig(t *testing.T) {
	_, err := setup.PlanRootBot(setup.RootBotFacts{Command: "init", Remote: true, SystemConfig: true}, "/etc/basalt/engine.json")
	if !errors.Is(err, setup.ErrRootBotSystemConfig) {
		t.Fatalf("err = %v, want ErrRootBotSystemConfig", err)
	}
	// With a service manager the system config is today's service setup.
	step, err := setup.PlanRootBot(setup.RootBotFacts{Command: "init", Remote: true, SystemConfig: true, ManagerRunning: true}, "/etc/basalt/engine.json")
	if err != nil || step != setup.RootBotNone {
		t.Fatalf("with a service manager = %v, %v", step, err)
	}
}
