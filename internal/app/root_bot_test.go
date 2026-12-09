package app

import (
	"testing"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/platform/osservice"
	"github.com/basaltdbhq/basaltdb/internal/setup"
)

// A service is set up when the system config or the unit file that basalt
// service install writes exists; with neither, root init --remote becomes
// the bot user.
func TestRootBotServiceFacts(t *testing.T) {
	t.Parallel()
	unit, cfg := osservice.SystemdUnitPath, config.DefaultPath("linux")
	cases := []struct {
		name  string
		there map[string]bool
		want  setup.RootBotStep
	}{
		{"neither", map[string]bool{}, setup.RootBotBecome},
		{"unit file only", map[string]bool{unit: true}, setup.RootBotNone},
		{"system config only", map[string]bool{cfg: true}, setup.RootBotNone},
		{"both", map[string]bool{unit: true, cfg: true}, setup.RootBotNone},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Parallel()
			f := setup.RootBotFacts{Command: "init", Remote: true}
			f.SystemConfig, f.ServiceUnit = serviceFacts("linux", func(p string) bool { return c.there[p] })
			got, err := setup.PlanRootBot(f)
			if err != nil || got != c.want {
				t.Fatalf("PlanRootBot = %v, %v; want %v", got, err, c.want)
			}
		})
	}
}
