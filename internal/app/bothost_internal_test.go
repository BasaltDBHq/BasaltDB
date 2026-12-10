package app

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/bothostspec"
	"github.com/basaltdbhq/basaltdb/internal/platform/cli"
)

// stepBotHosts is a bot computer adapter whose answer the test changes:
// fact is why it is not one, nil when it is.
type stepBotHosts struct {
	host bothostspec.Host
	fact error
}

func (s *stepBotHosts) Check() (bothostspec.Host, error) {
	if s.fact != nil {
		return bothostspec.Host{}, s.fact
	}
	return s.host, nil
}

func (s *stepBotHosts) Recognize() (bothostspec.Host, bool) {
	h, err := s.Check()
	return h, err == nil
}

// useBotHosts puts a as the process's adapter, with nothing asked yet, and
// puts the real one back after the test. Not parallel: the host is the
// process's.
func useBotHosts(t *testing.T, a botHostAdapter) {
	t.Helper()
	saved := botHosts
	botHosts = a
	resetBotHostState()
	t.Cleanup(func() {
		botHosts = saved
		resetBotHostState()
	})
}

func resetBotHostState() {
	botHostState.Lock()
	botHostState.asked, botHostState.host = false, bothostspec.Host{}
	botHostState.Unlock()
}

// A fresh bot computer is not one at the process's first ask (its engine
// folder is init's to make). Once init's check recognizes it, the shell and
// the setup host made before then walk from its anchor, and root's second
// config path is the engine folder's.
func TestBotHostBecomesTheProcessesOnceInitRecognizesIt(t *testing.T) {
	muse := bothostspec.Host{Name: "Muse", Anchor: "/kept/basalt", EngineDir: "/kept/basalt/basalt-engine", Binary: "/kept/basalt/bin/basalt"}
	a := &stepBotHosts{host: muse, fact: &bothostspec.FactError{Path: muse.EngineDir, Missing: true, Repair: bothostspec.RepairMakeEngineDir}}
	useBotHosts(t, a)

	sh, sh2 := appShell(), appSetupHost()
	require.Empty(t, sh.host.anchor(), "the first ask: not recognized")
	require.Empty(t, sh2.host.anchor())
	require.Empty(t, osHost{}.BotEngineConfig())

	_, err := sh2.CheckBotHost()
	require.ErrorIs(t, err, bothostspec.ErrNotRecognized)
	require.Empty(t, sh.host.anchor(), "a failed check changes nothing")

	a.fact = nil // init made the engine folder
	got, err := sh2.CheckBotHost()
	require.NoError(t, err)
	require.Equal(t, muse, got)
	require.Equal(t, muse.Anchor, sh.host.anchor(), "the shell made before walks from the anchor")
	require.Equal(t, muse.Anchor, sh2.host.anchor())
	require.Equal(t, "/kept/basalt/basalt-engine/engine.json", osHost{}.BotEngineConfig())

	// Recognized stays recognized for the process: a later failing fact (an
	// upgraded binary no longer the running one) does not take it back.
	a.fact = errors.New("not the running binary")
	require.Equal(t, muse.Anchor, appShell().host.anchor())
}

// On any other computer nothing is recognized: the walk starts at /, root
// has no second config path, and a zero host value is the same.
func TestBotHostNotRecognizedKeepsTheStrictWalk(t *testing.T) {
	useBotHosts(t, &stepBotHosts{fact: bothostspec.ErrNotRecognized})
	require.Empty(t, appShell().host.anchor())
	require.Empty(t, appSetupHost().host.anchor())
	require.Empty(t, osHost{}.BotEngineConfig())
	_, err := appSetupHost().CheckBotHost()
	require.ErrorIs(t, err, bothostspec.ErrNotRecognized)
	require.Empty(t, appShell().host.anchor())
	require.Empty(t, shell{}.host.anchor(), "a shell with no host walks from /")
	require.Empty(t, setupHost{}.host.anchor())
}

// As root on a computer whose bot markers hold, a folder fact init does not
// repair (here, the binary that is not the running one) ends basalt init
// --remote before anything is read or written: exit 1, the fact and its
// fix, and KEY_ERROR.
func TestRootInitRemoteRefusesABotFactItDoesNotRepair(t *testing.T) {
	fact := &bothostspec.FactError{
		Host: "Muse", Path: "/kept/basalt/bin/basalt", Problem: "is not the running binary",
		Fix: "run basalt as /kept/basalt/bin/basalt",
	}
	useBotHosts(t, &stepBotHosts{fact: fact})
	system := filepath.Join(t.TempDir(), "basalt", "engine.json")
	var stdout, stderr bytes.Buffer
	c := noDB(t).io(&stdout, &stderr)
	c.SystemConfigPath = system
	code := runInit(c, appSetupHost(), []string{"--remote", "--agent", "muse_bot"})
	require.Equal(t, cli.ExitError, code, stderr.String())
	require.Contains(t, stderr.String(), "/kept/basalt/bin/basalt is not the running binary; run basalt as /kept/basalt/bin/basalt")
	require.Contains(t, stderr.String(), "KEY_ERROR")
	require.Empty(t, stdout.String())
	require.NoDirExists(t, filepath.Dir(system), "nothing written")
}
