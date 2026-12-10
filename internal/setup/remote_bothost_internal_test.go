//go:build unix

package setup

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/bothostspec"
)

var museHost = bothostspec.Host{
	Name: "Muse", KeptFolder: "/home/hatch", Anchor: "/home/hatch/basalt",
	EngineDir: "/home/hatch/basalt/basalt-engine", Binary: "/home/hatch/basalt/bin/basalt",
}

// botHostSteps is a RemoteHost whose CheckBotHost answers checks in turn
// (the last one again once they run out) and whose RepairBotHost records
// each repair, failing with repairErr. Any other call panics on the nil
// RemoteHost.
type botHostSteps struct {
	RemoteHost
	checks    []error
	repaired  []bothostspec.FactError
	repairErr error
}

func (h *botHostSteps) CheckBotHost() (bothostspec.Host, error) {
	err := h.checks[0]
	if len(h.checks) > 1 {
		h.checks = h.checks[1:]
	}
	if err != nil {
		return bothostspec.Host{}, err
	}
	return museHost, nil
}

func (h *botHostSteps) RepairBotHost(fe bothostspec.FactError) error {
	h.repaired = append(h.repaired, fe)
	return h.repairErr
}

func writable(path string) error {
	return &bothostspec.FactError{
		Host: "Muse", Path: path, Problem: "is writable by group or others (mode 2775)",
		Fix: "chmod go-w " + path, Repair: bothostspec.RepairGroupOtherWrite,
	}
}

func missingEngineDir() error {
	return &bothostspec.FactError{
		Host: "Muse", Path: museHost.EngineDir, Problem: "does not exist",
		Fix: "run basalt init --remote as root", Missing: true, Repair: bothostspec.RepairMakeEngineDir,
	}
}

// A fresh bot computer: init removes group and other write from the anchor,
// bin/ and the binary, says so for each, makes the engine folder, and the
// computer is then recognized.
func TestRecognizeBotHostRepairsAFreshComputer(t *testing.T) {
	t.Parallel()
	h := &botHostSteps{checks: []error{
		writable(museHost.Anchor), writable("/home/hatch/basalt/bin"), writable(museHost.Binary), missingEngineDir(), nil,
	}}
	var notes bytes.Buffer
	got, err := RecognizeBotHost(h, &notes, true)
	require.NoError(t, err)
	require.Equal(t, museHost, got)
	require.Len(t, h.repaired, 4)
	require.Equal(t, bothostspec.RepairMakeEngineDir, h.repaired[3].Repair)
	for _, p := range []string{museHost.Anchor, "/home/hatch/basalt/bin", museHost.Binary} {
		require.Contains(t, notes.String(), "basalt: "+p+" is writable by group or others (mode 2775); removed that write (chmod go-w), so only root can change it\n")
	}
	require.NotContains(t, notes.String(), "basalt-engine", "making the engine folder is not a change to say")
}

// A computer that is already one: nothing is repaired, nothing said.
func TestRecognizeBotHostRecognizedAsIs(t *testing.T) {
	t.Parallel()
	h := &botHostSteps{checks: []error{nil}}
	var notes bytes.Buffer
	got, err := RecognizeBotHost(h, &notes, true)
	require.NoError(t, err)
	require.Equal(t, museHost, got)
	require.Empty(t, h.repaired)
	require.Empty(t, notes.String())
}

// Markers that do not hold: no bot computer, no error, nothing repaired.
// The run goes on as root on any other computer does.
func TestRecognizeBotHostMarkersDoNotHold(t *testing.T) {
	t.Parallel()
	h := &botHostSteps{checks: []error{fmt.Errorf("%w: not Linux", bothostspec.ErrNotRecognized)}}
	var notes bytes.Buffer
	got, err := RecognizeBotHost(h, &notes, true)
	require.NoError(t, err)
	require.False(t, got.Recognized())
	require.Empty(t, h.repaired)
	require.Empty(t, notes.String())
}

// A fact init does not repair ends the run in KEY_ERROR, naming the fact
// and its fix, with nothing changed.
func TestRecognizeBotHostRefusesAFactItDoesNotRepair(t *testing.T) {
	t.Parallel()
	notRunning := &bothostspec.FactError{
		Host: "Muse", Path: museHost.Binary, Problem: "is not the running binary",
		Fix: "run basalt as " + museHost.Binary,
	}
	h := &botHostSteps{checks: []error{notRunning}}
	_, err := RecognizeBotHost(h, io.Discard, true)
	require.ErrorIs(t, err, bothostspec.ErrNotRecognized)
	require.ErrorContains(t, err, museHost.Binary+" is not the running binary; run basalt as "+museHost.Binary)
	require.ErrorContains(t, err, "KEY_ERROR")
	require.Empty(t, h.repaired)
}

// A removal makes no engine folder: without one there is nothing to remove.
func TestRecognizeBotHostRemovalMakesNoEngineFolder(t *testing.T) {
	t.Parallel()
	h := &botHostSteps{checks: []error{writable(museHost.Binary), missingEngineDir()}}
	var notes bytes.Buffer
	_, err := RecognizeBotHost(h, &notes, false)
	require.ErrorIs(t, err, ErrNothingToRemove)
	require.NotContains(t, err.Error(), "init --remote", "a removal never says to set up")
	require.Len(t, h.repaired, 1, "the write is still removed")
	require.Equal(t, bothostspec.RepairGroupOtherWrite, h.repaired[0].Repair)
}

// A repair that fails ends the run, naming the fact and why.
func TestRecognizeBotHostRepairFails(t *testing.T) {
	t.Parallel()
	h := &botHostSteps{checks: []error{writable(museHost.Anchor)}, repairErr: errors.New("operation not permitted")}
	var notes bytes.Buffer
	_, err := RecognizeBotHost(h, &notes, true)
	require.ErrorContains(t, err, museHost.Anchor+" is writable by group or others")
	require.ErrorContains(t, err, "basalt init could not change it: operation not permitted")
	require.Empty(t, notes.String())
}

// A fact that keeps failing after its repair stops after a bounded number
// of rounds.
func TestRecognizeBotHostStopsWhenFactsKeepChanging(t *testing.T) {
	t.Parallel()
	h := &botHostSteps{checks: []error{writable(museHost.Anchor)}}
	_, err := RecognizeBotHost(h, io.Discard, true)
	require.ErrorContains(t, err, "keep changing")
	require.Len(t, h.repaired, maxBotHostRepairs)
}

// rootEnv is root's RemoteEnv for paths and the key: the person who ran
// sudo is uid 1000 ("person"), the system config is /etc/basalt/engine.json,
// and the config at the path in configs is read (none: it does not exist).
type rootEnv struct {
	RemoteEnv
	configs map[string]config.Config
}

func (rootEnv) Euid() int                    { return 0 }
func (rootEnv) ConfigFlag() string           { return "" }
func (rootEnv) SystemConfig() string         { return "/etc/basalt/engine.json" }
func (rootEnv) Goos() string                 { return "linux" }
func (rootEnv) InvokingUID() (uint32, error) { return 1000, nil }
func (rootEnv) InvokingUser() (string, error) {
	return "person", nil
}
func (rootEnv) Now() time.Time { return time.Unix(1_800_000_000, 0) }

func (e rootEnv) LoadEngineConfig(path string) (config.Config, error) {
	cfg, ok := e.configs[path]
	if !ok {
		return config.Config{}, fs.ErrNotExist
	}
	return cfg, nil
}

// rootFiles is root's RemoteHost for paths and the key: it records the
// directories opened and whether the key asked for its state directory to
// be made, and refuses the key with keyErr.
type rootFiles struct {
	RemoteHost
	credDir, configDir string
	trusted            int
	makeState          *bool
	keyErr             error
}

func (*rootFiles) PathCredFiles() CredFiles               { return nil }
func (h *rootFiles) RootTrustedOwner(string) (int, error) { return h.trusted, nil }
func (*rootFiles) MissingPaths([]string) []string         { return nil }

func (h *rootFiles) OpenRootCredFiles(dir string, _ int) (CredFiles, error) {
	h.credDir = dir
	return credFilesStub{}, nil
}

// credFilesStub is CredFiles that paths only keeps: any call panics.
type credFilesStub struct{ CredFiles }

func (h *rootFiles) OpenRootConfigDir(dir string, _ int) (RootConfigDir, error) {
	h.configDir = dir
	return &fakeConfigDir{}, nil
}

func (h *rootFiles) RootEngineKey(_, _ string, _ RootConfigDir, _ func() time.Time, makeState bool) ([]byte, error) {
	h.makeState = &makeState
	return nil, h.keyErr
}

func rootRun(env rootEnv, h *rootFiles, bot bothostspec.Host) *remoteInit {
	return &remoteInit{env: env, host: h, f: RemoteFlags{
		Agent: "muse_bot", Prefix: "bt", ConfigPath: "/etc/basalt/engine.json", OperatedBy: OperatedByAgent, BotHost: bot,
	}}
}

// On a recognized bot computer, root's config, credential, state and
// sockets are all in the engine folder; the OS user is root and no person
// is recorded, even with SUDO_UID set.
func TestRootPathsOnABotComputer(t *testing.T) {
	t.Parallel()
	h := &rootFiles{}
	r := rootRun(rootEnv{}, h, museHost)
	require.NoError(t, r.paths())
	require.Equal(t, "/home/hatch/basalt/basalt-engine/engine.json", r.f.ConfigPath)
	require.Equal(t, "/home/hatch/basalt/basalt-engine/state", r.settings.StateDir)
	require.Equal(t, "/home/hatch/basalt/basalt-engine/state", r.stateDir)
	require.Equal(t, "/home/hatch/basalt/basalt-engine/run", r.settings.SocketDir)
	require.Equal(t, "/home/hatch/basalt/basalt-engine/agents/muse_bot.url", r.credFile)
	require.Equal(t, "/home/hatch/basalt/basalt-engine/agents", h.credDir)
	require.Equal(t, "/home/hatch/basalt/basalt-engine", h.configDir)
	require.Equal(t, "root", r.osUser)
	require.Empty(t, r.settings.PersonUIDs)
	require.Empty(t, r.serviceNote)
	require.Equal(t, config.Mode(""), r.settings.Mode)
}

// Root on any other computer: nothing changes. The system config, the
// system state and socket directories, the person who ran sudo recorded,
// and the OS user who ran the command.
func TestRootPathsWithoutABotComputerAreUnchanged(t *testing.T) {
	t.Parallel()
	h := &rootFiles{}
	r := rootRun(rootEnv{}, h, bothostspec.Host{})
	require.NoError(t, r.paths())
	require.Equal(t, "/etc/basalt/engine.json", r.f.ConfigPath)
	require.Empty(t, r.settings.StateDir)
	require.Equal(t, config.DefaultStateDir("linux"), r.stateDir)
	require.Equal(t, config.DefaultSocketDir("linux"), r.settings.SocketDir)
	require.Equal(t, "/etc/basalt/agents/muse_bot.url", r.credFile)
	require.Equal(t, "/etc/basalt/agents", h.credDir)
	require.Equal(t, "/etc/basalt", h.configDir)
	require.Equal(t, "person", r.osUser)
	require.Equal(t, []uint32{1000}, r.settings.PersonUIDs)
}

// On a bot computer, a config whose state or socket directory is outside
// the engine folder is refused before anything is opened; the same config
// on any other computer is read as before.
func TestRootPathsOnABotComputerRefuseDirsOutsideTheEngineFolder(t *testing.T) {
	t.Parallel()
	for field, cfg := range map[string]config.Config{
		"stateDir":  {StateDir: "/var/lib/basalt", SocketDir: "/home/hatch/basalt/basalt-engine/run"},
		"socketDir": {StateDir: "/home/hatch/basalt/basalt-engine/state", SocketDir: "/home/hatch/basalt/basalt-engine/../run"},
	} {
		t.Run(field, func(t *testing.T) {
			t.Parallel()
			h := &rootFiles{}
			env := rootEnv{configs: map[string]config.Config{museHost.ConfigPath(): cfg}}
			err := rootRun(env, h, museHost).paths()
			require.ErrorContains(t, err, "names "+field)
			require.ErrorContains(t, err, "outside the engine folder "+museHost.EngineDir)
			require.Empty(t, h.configDir, "nothing opened")
		})
	}
	h := &rootFiles{}
	env := rootEnv{configs: map[string]config.Config{"/etc/basalt/engine.json": {StateDir: "/var/lib/basalt", SocketDir: "/run/basalt"}}}
	require.NoError(t, rootRun(env, h, bothostspec.Host{}).paths())
}

// The engine key as root: on a bot computer init makes the state folder;
// anywhere else it never does, and a refused key says no bot computer was
// recognized, ending in KEY_ERROR as before.
func TestRootEngineKeyOnAndOffABotComputer(t *testing.T) {
	t.Parallel()
	refused := errors.New("the state directory /var/lib/basalt does not exist yet")

	h := &rootFiles{keyErr: refused}
	r := rootRun(rootEnv{}, h, bothostspec.Host{})
	_, err := r.loadEngineKey()
	require.NotNil(t, h.makeState)
	require.False(t, *h.makeState, "never made off a bot computer")
	require.ErrorContains(t, err, "the engine's key file is refused (the state directory /var/lib/basalt does not exist yet; "+
		bothostspec.NotRecognized+"); the agent's status tool shows KEY_ERROR")

	h = &rootFiles{keyErr: refused}
	r = rootRun(rootEnv{}, h, museHost)
	_, err = r.loadEngineKey()
	require.True(t, *h.makeState)
	require.ErrorContains(t, err, "KEY_ERROR")
	require.NotContains(t, err.Error(), bothostspec.NotRecognized)

	h = &rootFiles{}
	r = rootRun(rootEnv{}, h, museHost)
	key, err := r.loadEngineKey()
	require.NoError(t, err)
	require.NotNil(t, key)
}
