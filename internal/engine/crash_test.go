package engine_test

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/bothostspec"
	"github.com/basaltdbhq/basaltdb/internal/core/servicespec"
	"github.com/basaltdbhq/basaltdb/internal/engine"
)

// saved is one SaveIn call a fakeRecorder took.
type saved struct {
	dir    string
	shared bool
	in     servicespec.CrashInput
}

// fakeRecorder fails in the directories in fail and records every call.
type fakeRecorder struct {
	fail, notPruned map[string]bool
	calls           *[]saved
}

func (r fakeRecorder) SaveIn(dir string, shared bool, in servicespec.CrashInput) (string, error) {
	*r.calls = append(*r.calls, saved{dir, shared, in})
	if r.fail[dir] {
		return "", errors.New("disk full in " + dir)
	}
	if r.notPruned[dir] {
		return "r-2", fmt.Errorf("%w: permission denied", servicespec.ErrCrashNotPruned)
	}
	return "r-1", nil
}

// fakeCrashHost has its per-user config directory at base.
type fakeCrashHost struct {
	engine.Machine // never reached by a crash report
	rec            fakeRecorder
	base           string
}

func (h fakeCrashHost) UserConfigDir() (string, error) { return h.base, nil }

func (h fakeCrashHost) NewRecorder() engine.Recorder { return h.rec }

func (fakeCrashHost) TerminalText(s string) string { return "<" + s + ">" }

func (fakeCrashHost) InfoOwnerUID(os.FileInfo) (int, bool) { return 0, false }

func (fakeCrashHost) LastStopHashEngineJSON(string) string { return "" }

func (fakeCrashHost) WriteFileAtomic(string, []byte) error { return nil }

func (fakeCrashHost) HeldAtEveryLook(func() bool, func(time.Duration)) bool { return false }

func (fakeCrashHost) LoadEngineConfigAs(int, string) (config.Config, error) {
	return config.Config{}, nil
}

// crashDirsOf are the person's and the system's crash directories for a
// person whose config directory is base.
func crashDirsOf(base string) (user, state string) {
	return filepath.Join(base, config.UserDirName, servicespec.CrashDirName),
		filepath.Join(config.DefaultStateDir(runtime.GOOS), servicespec.CrashDirName)
}

func TestReportPanicNamesTheSavedReport(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	user, state := crashDirsOf(base)
	var calls []saved
	h := fakeCrashHost{rec: fakeRecorder{fail: map[string]bool{state: true}, calls: &calls}, base: base}
	var w bytes.Buffer
	engine.ReportPanic(h, h, &w, "engine", "boom", []byte("stack"))
	require.Equal(t, "basalt: crashed; report r-1 was saved in <"+user+">: the agent's status tool names it, with the link to file it on GitHub\n", w.String())
	require.Equal(t, []saved{
		{state, true, servicespec.CrashInput{Command: "engine", Kind: servicespec.CrashKindPanic, ErrorCode: "INTERNAL", Value: "boom", Stack: []byte("stack")}},
		{user, false, servicespec.CrashInput{Command: "engine", Kind: servicespec.CrashKindPanic, ErrorCode: "INTERNAL", Value: "boom", Stack: []byte("stack")}},
	}, calls, "the engine tries its state directory first, and shares only that one")
}

// A report written whose older reports could not be deleted is saved: the
// line names it.
func TestReportPanicNamesAReportSavedWithoutPruning(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	_, state := crashDirsOf(base)
	var calls []saved
	h := fakeCrashHost{rec: fakeRecorder{notPruned: map[string]bool{state: true}, calls: &calls}, base: base}
	var w bytes.Buffer
	engine.ReportPanic(h, h, &w, "engine", "boom", nil)
	require.Equal(t, "basalt: crashed; report r-2 was saved in <"+state+">: the agent's status tool names it, with the link to file it on GitHub\n", w.String())
	require.Len(t, calls, 1, "the saved report ends the tries")
}

func TestReportPanicSaysWhenNothingIsSaved(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	user, state := crashDirsOf(base)
	var calls []saved
	h := fakeCrashHost{rec: fakeRecorder{fail: map[string]bool{user: true, state: true}, calls: &calls}, base: base}
	var w bytes.Buffer
	engine.ReportPanic(h, h, &w, "init", "boom", nil)
	require.Equal(t, "basalt: crashed, and the crash report could not be saved (<disk full in "+state+">)\n", w.String())
	require.Equal(t, []string{user, state}, []string{calls[0].dir, calls[1].dir}, "a command other than the engine tries the person's directory first")
	require.False(t, calls[0].shared || calls[1].shared, "a command other than the engine shares no directory")
}

type configDir struct {
	dir string
	err error
}

func (c configDir) UserConfigDir() (string, error) { return c.dir, c.err }

func TestUserCrashDir(t *testing.T) {
	t.Parallel()
	base := t.TempDir()
	require.Equal(t, filepath.Join(base, config.UserDirName, servicespec.CrashDirName), engine.UserCrashDir(configDir{dir: base}))
	require.Empty(t, engine.UserCrashDir(configDir{err: errors.New("no home")}))
}

// fakeBotCrashHost is fakeCrashHost on a recognized bot computer whose
// crash directory is bot.
type fakeBotCrashHost struct {
	fakeCrashHost
	bot string
}

func (h fakeBotCrashHost) BotCrashDir() string { return h.bot }

// On a recognized bot computer every command saves its crash report in the
// engine folder first: root's config and the default state directory are
// reset at a replacement.
func TestReportPanicOnABotComputerSavesInTheEngineFolder(t *testing.T) {
	t.Parallel()
	for _, command := range []string{"mcp", "engine"} {
		var calls []saved
		h := fakeBotCrashHost{fakeCrashHost: fakeCrashHost{rec: fakeRecorder{calls: &calls}, base: t.TempDir()}, bot: "/kept/basalt/basalt-engine/state/crash"}
		var out bytes.Buffer
		engine.ReportPanic(h, h, &out, command, "boom", nil)
		require.Len(t, calls, 1, command)
		require.Equal(t, h.bot, calls[0].dir, command)
		require.False(t, calls[0].shared, "the engine folder is root's alone")
		require.Contains(t, out.String(), "saved in </kept/basalt/basalt-engine/state/crash>", command)
	}
	// None recognized: the directories of today, in today's order.
	var calls []saved
	base := t.TempDir()
	user, state := crashDirsOf(base)
	h := fakeBotCrashHost{fakeCrashHost: fakeCrashHost{rec: fakeRecorder{calls: &calls, fail: map[string]bool{user: true, state: true}}, base: base}}
	engine.ReportPanic(h, h, &bytes.Buffer{}, "mcp", "boom", nil)
	require.Equal(t, []string{user, state}, []string{calls[0].dir, calls[1].dir})
}

func TestBotCrashDir(t *testing.T) {
	t.Parallel()
	host := bothostspec.Host{Name: "Bot", Anchor: "/kept/basalt", EngineDir: "/kept/basalt/basalt-engine", Binary: "/kept/basalt/bin/basalt"}
	present := func(string) error { return nil }
	require.Equal(t, "/kept/basalt/basalt-engine/state/crash", engine.BotCrashDir(host, present))
	require.Empty(t, engine.BotCrashDir(bothostspec.Host{}, present), "no recognized computer")
	var asked string
	require.Empty(t, engine.BotCrashDir(host, func(p string) error { asked = p; return os.ErrNotExist }),
		"a removed engine (no engine.json) gets no folder back")
	require.Equal(t, host.ConfigPath(), asked)
}
