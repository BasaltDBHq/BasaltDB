package setupcli_test

import (
	"testing"

	"github.com/basaltdbhq/basaltdb/internal/setup"
	"github.com/basaltdbhq/basaltdb/internal/setup/in/setupcli"
)

func TestRootBotArgs(t *testing.T) {
	cases := []struct {
		args []string
		want setup.RootBotFacts
	}{
		{nil, setup.RootBotFacts{}},
		{[]string{"init", "--remote", "--agent", "bot"}, setup.RootBotFacts{Command: "init", Remote: true}},
		{[]string{"init", "--remove"}, setup.RootBotFacts{Command: "init", Remove: true}},
		{[]string{"init", "--remote", "--config=/x/engine.json"}, setup.RootBotFacts{Command: "init", Remote: true, ConfigGiven: true}},
		{[]string{"init", "--remote", "-config", "/x/engine.json"}, setup.RootBotFacts{Command: "init", Remote: true, ConfigGiven: true}},
		{[]string{"mcp", "--agent", "bot"}, setup.RootBotFacts{Command: "mcp"}},
		{[]string{"init", "--", "--remote"}, setup.RootBotFacts{Command: "init"}},
	}
	for _, c := range cases {
		if got := setupcli.RootBotArgs(c.args); got != c.want {
			t.Errorf("RootBotArgs(%q) = %+v, want %+v", c.args, got, c.want)
		}
	}
}
