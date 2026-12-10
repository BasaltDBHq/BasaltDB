package cli

import (
	"net"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// userHost is a person (not root) whose config directory is dir.
type userHost struct {
	Machine
	dir string
}

func (h userHost) Euid() int                      { return 501 }
func (h userHost) UserConfigDir() (string, error) { return h.dir, nil }

func writeConfig(t *testing.T, path string, agents ...string) {
	t.Helper()
	body := ""
	for i, a := range agents {
		if i > 0 {
			body += ","
		}
		body += `{"name": "` + a + `", "osUser": "u", "store": {"kind": "POSTGRES", "credentialFile": "/x/` + a + `.url"}}`
	}
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
	require.NoError(t, os.WriteFile(path, []byte(`{"socketDir": "/s", "agents": [`+body+`]}`), 0o600))
}

// twoConfigs is a machine with a system and a user engine config.
func twoConfigs(t *testing.T, system, user []string) (*IO, string, string) {
	t.Helper()
	dir := t.TempDir()
	sysPath := filepath.Join(dir, "etc", "engine.json")
	userPath := filepath.Join(dir, "home", "basalt", "engine.json")
	writeConfig(t, sysPath, system...)
	writeConfig(t, userPath, user...)
	c := &IO{Host: userHost{dir: filepath.Join(dir, "home")}, SystemConfigPath: sysPath}
	return c, sysPath, userPath
}

// With two configs and the agent in exactly one, that one is used.
func TestFindConfigPicksTheConfigThatHoldsTheAgent(t *testing.T) {
	t.Parallel()
	c, sys, user := twoConfigs(t, []string{"demo_bot"}, []string{"other"})
	got, err := c.FindConfig("demo_bot")
	require.NoError(t, err)
	require.Equal(t, sys, got)
	got, err = c.FindConfig("other")
	require.NoError(t, err)
	require.Equal(t, user, got)
}

// The agent in both or in neither: a refusal that names it and both paths.
func TestFindConfigRefusesWhenTheAgentIsInBothOrNeither(t *testing.T) {
	t.Parallel()
	c, sys, user := twoConfigs(t, []string{"a", "shared"}, []string{"b", "shared"})
	for _, agent := range []string{"shared", "missing"} {
		got, err := c.FindConfig(agent)
		require.Empty(t, got)
		var e *AgentConfigsError
		require.ErrorAs(t, err, &e)
		require.Contains(t, err.Error(), agent)
		require.Contains(t, err.Error(), sys)
		require.Contains(t, err.Error(), user)
		require.Equal(t, agent == "shared", e.InBoth)
	}
}

// Without an agent the current rule stays: two configs refuse, naming both.
func TestFindConfigWithoutAnAgentRefusesTwoConfigs(t *testing.T) {
	t.Parallel()
	c, sys, user := twoConfigs(t, []string{"a"}, []string{"b"})
	_, err := c.FindConfig("")
	require.ErrorContains(t, err, "two engine configs")
	require.ErrorContains(t, err, sys)
	require.ErrorContains(t, err, user)
}

// One config only: it is used whatever the agent.
func TestFindConfigWithOneConfigIgnoresTheAgent(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	sys := filepath.Join(dir, "etc", "engine.json")
	writeConfig(t, sys, "a")
	c := &IO{Host: userHost{dir: filepath.Join(dir, "home")}, SystemConfigPath: sys}
	got, err := c.FindConfig("nobody")
	require.NoError(t, err)
	require.Equal(t, sys, got)
}

// The owner's case: the system config is a service engine's and this person
// cannot read it. The agent's socket in the service's socket directory says
// the system config is the one; with no socket and the agent not in the
// user's config, the refusal says the service config cannot be read.
func TestFindConfigWithAnUnreadableSystemConfig(t *testing.T) {
	t.Parallel()
	c, sys, user := twoConfigs(t, []string{"bot"}, []string{"other"})
	require.NoError(t, os.Chmod(sys, 0))
	t.Cleanup(func() { _ = os.Chmod(sys, 0o600) })
	if _, err := os.ReadFile(sys); err == nil {
		t.Skip("the file is readable here (root)")
	}
	c.Paths.SocketDir = filepath.Join(filepath.Dir(sys), "run")
	require.NoError(t, os.MkdirAll(c.Paths.SocketDir, 0o700))

	_, err := c.FindConfig("bot")
	var e *AgentConfigsError
	require.ErrorAs(t, err, &e)
	require.True(t, e.SystemUnreadable)
	require.ErrorContains(t, err, "cannot be read")
	require.ErrorContains(t, err, "not running")
	require.NotContains(t, err.Error(), "in neither")

	ln, err := net.Listen("unix", filepath.Join(c.Paths.SocketDir, "bot.sock"))
	if err != nil {
		t.Skip("no unix socket here: " + err.Error())
	}
	t.Cleanup(func() { _ = ln.Close() })
	got, err := c.FindConfig("bot")
	require.NoError(t, err)
	require.Equal(t, sys, got)
	got, err = c.FindConfig("other")
	require.NoError(t, err)
	require.Equal(t, user, got)
}

// A system config directory this user may not read is neither "absent" nor
// a config that "exists already": the refusal says it cannot tell.
func TestRefuseSecondConfigSaysWhenTheSystemConfigCannotBeRead(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("root reads every directory")
	}
	dir := t.TempDir()
	locked := filepath.Join(dir, "etc")
	require.NoError(t, os.MkdirAll(locked, 0o700))
	require.NoError(t, os.Chmod(locked, 0o000))
	t.Cleanup(func() { _ = os.Chmod(locked, 0o700) })
	c := &IO{Host: userHost{dir: filepath.Join(dir, "home")}, SystemConfigPath: filepath.Join(locked, "engine.json")}
	err := c.RefuseSecondConfig()
	require.ErrorContains(t, err, "cannot tell whether the engine config")
	require.NotContains(t, err.Error(), "exists already")
}

func TestRefuseSecondConfigStillRefusesAnExistingSystemConfig(t *testing.T) {
	t.Parallel()
	c, _, _ := twoConfigs(t, []string{"demo_bot"}, nil)
	require.ErrorContains(t, c.RefuseSecondConfig(), "exists already")
	c.SystemConfigPath = filepath.Join(t.TempDir(), "none", "engine.json")
	require.NoError(t, c.RefuseSecondConfig())
}

// rootHost is root, on a recognized bot computer whose engine config is
// bot ("" for none).
type rootHost struct {
	Machine
	bot string
}

func (rootHost) Euid() int                      { return 0 }
func (rootHost) UserConfigDir() (string, error) { return "/root/.config", nil }

// rootBotHost is a rootHost that knows the bot computer.
type rootBotHost struct{ rootHost }

func (h rootBotHost) BotEngineConfig() string { return h.bot }

// Root has the system config only, unless the computer is a recognized bot
// computer: then the engine folder's config is its second path.
func TestDiscoverConfigRootOnABotComputer(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	system := filepath.Join(dir, "etc", "engine.json")
	bot := filepath.Join(dir, "kept", "basalt", "basalt-engine", "engine.json")
	writeConfig(t, bot, "muse_bot")

	got, err := DiscoverConfig(rootHost{}, system)
	require.NoError(t, err)
	require.Equal(t, system, got, "root anywhere else: the system path, as before")

	got, err = DiscoverConfig(rootBotHost{rootHost{}}, system)
	require.NoError(t, err)
	require.Equal(t, system, got, "not recognized: the system path")

	got, err = DiscoverConfig(rootBotHost{rootHost{bot: bot}}, system)
	require.NoError(t, err)
	require.Equal(t, bot, got, "the engine folder's config")

	writeConfig(t, system, "other")
	_, err = DiscoverConfig(rootBotHost{rootHost{bot: bot}}, system)
	require.Error(t, err, "both: refused, as two configs are")
}

// A person never gets the bot computer's config: theirs is in their own
// config directory.
func TestDiscoverConfigBotPathIsRootsOnly(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	system := filepath.Join(dir, "etc", "engine.json")
	got, err := DiscoverConfig(userBotHost{userHost: userHost{dir: filepath.Join(dir, "home")}}, system)
	require.NoError(t, err)
	require.Equal(t, system, got)
}

// userBotHost is a person on a computer that answers a bot config path.
type userBotHost struct{ userHost }

func (userBotHost) BotEngineConfig() string { return "/kept/basalt/basalt-engine/engine.json" }
