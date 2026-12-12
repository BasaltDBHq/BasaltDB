//go:build linux

package bothost

import (
	"bytes"
	"errors"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/bothostspec"
	"github.com/basaltdbhq/basaltdb/internal/engine"
	"github.com/basaltdbhq/basaltdb/internal/handoff/out/handofffiles"
	"github.com/basaltdbhq/basaltdb/internal/platform/osservice"
	"github.com/basaltdbhq/basaltdb/internal/setup"
	"github.com/basaltdbhq/basaltdb/internal/setup/out/credfiles"
	"github.com/basaltdbhq/basaltdb/internal/setup/out/trustdir"
)

// These tests make the files of a bot computer for real, at the paths the
// adapter states, and run as real root: they exist for the success paths
// that unit tests with fake facts cannot reach. They run only in the
// throwaway Linux container of make test-root (the CI containers job),
// which sets rootEnv, and never on a developer's computer or a CI host.
const (
	rootEnv   = "BASALT_TEST_BOTHOST_ROOT"
	helperEnv = "BASALT_TEST_BOTHOST_HELPER"
)

func requireRootContainer(t *testing.T) {
	t.Helper()
	if os.Getenv(rootEnv) != "1" || os.Geteuid() != 0 {
		t.Skip("makes the files of a bot computer: runs as root in a throwaway container only (make test-root)")
	}
	// A computer that already holds the host's folders is not a throwaway
	// container: change nothing there.
	for _, p := range []string{museKeptFolder, museRuntimeDir, museExecUnit} {
		if _, err := os.Lstat(p); err == nil {
			t.Fatalf("%s exists: this is not a throwaway container, so the test changes nothing", p)
		}
	}
}

// exeFacts are the computer's own facts, with the running binary named: the
// test binary is not the installed one.
type exeFacts struct {
	osFacts
	path string
}

func (e exeFacts) Executable() (Stat, error) { return e.Lstat(e.path) }

// saved puts path back as it was when the test ends: its target when it was
// a link, else its bytes, else its absence.
func saved(t *testing.T, path string) {
	t.Helper()
	if target, err := os.Readlink(path); err == nil {
		t.Cleanup(func() { _ = os.Remove(path); _ = os.Symlink(target, path) })
		return
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		t.Cleanup(func() { _ = os.Remove(path) })
		return
	}
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Remove(path); _ = os.WriteFile(path, raw, 0o644) })
}

type lay struct {
	anchor, bin, binary, engineDir string
}

func layout() lay {
	h := museHost()
	return lay{anchor: h.Anchor, bin: filepath.Dir(h.Binary), binary: h.Binary, engineDir: h.EngineDir}
}

func must(t *testing.T, err error) {
	t.Helper()
	require.NoError(t, err)
}

// museMarkers makes the markers as real files: os-release a link to
// /usr/lib/os-release carrying IMAGE_ID, the runtime folder, the command
// unit. No engine service exists.
func museMarkers(t *testing.T) {
	t.Helper()
	must(t, os.Remove(etcOSRelease))
	must(t, os.Symlink("../usr/lib/os-release", etcOSRelease))
	raw, err := os.ReadFile(usrOSRelease)
	if err != nil {
		raw = nil
	}
	raw = append(bytes.TrimRight(raw, "\n"), []byte("\nIMAGE_ID=hatch-image\n")...)
	must(t, os.Remove(usrOSRelease))
	must(t, os.WriteFile(usrOSRelease, raw, 0o644))
	must(t, os.MkdirAll(museRuntimeDir, 0o755))
	must(t, os.MkdirAll(filepath.Dir(museExecUnit), 0o755))
	must(t, os.WriteFile(museExecUnit, []byte("[Service]\nExecStart=/bin/true\n"), 0o644))
}

func removeMarkers(t *testing.T) {
	t.Helper()
	must(t, os.RemoveAll(museRuntimeDir))
	must(t, os.Remove(museExecUnit))
}

// museFolders makes the folders as Muse has them: the kept folder above the
// anchor owned by the host's user and group-writable (2770), the anchor,
// bin/ and the binary root's. The engine folder is init's to make.
func museFolders(t *testing.T) lay {
	t.Helper()
	l := layout()
	t.Cleanup(func() { _ = os.RemoveAll(museKeptFolder) })
	must(t, os.Mkdir(museKeptFolder, 0o755))
	must(t, os.Chown(museKeptFolder, 65534, 65534))
	must(t, os.Chmod(museKeptFolder, 0o770|fs.ModeSetgid))
	for _, d := range []string{l.anchor, l.bin} {
		must(t, os.Mkdir(d, 0o755))
		must(t, os.Chmod(d, 0o755))
	}
	self, err := os.Executable()
	must(t, err)
	src, err := os.Open(self)
	must(t, err)
	defer src.Close()
	dst, err := os.OpenFile(l.binary, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o755)
	must(t, err)
	_, err = io.Copy(dst, src)
	must(t, err)
	must(t, dst.Close())
	return l
}

func (l lay) facts() Muse { return Muse{Facts: exeFacts{path: l.binary}} }

func lstatOS(p string) (osservice.FileStat, error) {
	fi, err := os.Lstat(p)
	if err != nil {
		return osservice.FileStat{}, err
	}
	return osservice.FileStat{UID: fi.Sys().(*syscall.Stat_t).Uid, Mode: fi.Mode()}, nil
}

func modeOf(t *testing.T, p string) fs.FileMode {
	t.Helper()
	fi, err := os.Lstat(p)
	must(t, err)
	return fi.Mode()
}

func notRecognizedBy(t *testing.T, m Muse) {
	t.Helper()
	h, err := m.Check()
	require.ErrorIs(t, err, bothostspec.ErrNotRecognized)
	var fe *bothostspec.FactError
	require.False(t, errors.As(err, &fe), "a marker that does not hold is no fact error: %v", err)
	require.False(t, h.Recognized())
	_, ok := m.Recognize()
	require.False(t, ok)
}

// repairHost lets setup.RecognizeBotHost run init's own loop over this
// adapter and the real repairs.
type repairHost struct {
	setup.RemoteHost
	m Muse
}

func (h repairHost) CheckBotHost() (bothostspec.Host, error) { return h.m.Check() }

func (repairHost) RepairBotHost(fe bothostspec.FactError) error { return credfiles.RepairBotHost(fe) }

func TestMuseAdapterAsRoot(t *testing.T) {
	requireRootContainer(t)
	saved(t, etcOSRelease)
	saved(t, usrOSRelease)
	t.Cleanup(func() {
		_ = os.RemoveAll(museRuntimeDir)
		_ = os.Remove(museExecUnit)
		_ = os.RemoveAll("/etc/basalt")
	})
	museMarkers(t)
	l := museFolders(t)
	m := l.facts()
	notes := &strings.Builder{}

	t.Run("markers are real files", func(t *testing.T) {
		require.NotZero(t, modeOf(t, etcOSRelease)&fs.ModeSymlink, "/etc/os-release is a link, as on the image")
		target, err := os.Readlink(etcOSRelease)
		must(t, err)
		require.Equal(t, "../usr/lib/os-release", target)
		id, ok := m.imageID()
		require.True(t, ok)
		require.Equal(t, museImageID, id)
		require.True(t, modeOf(t, museRuntimeDir).IsDir())
		require.True(t, modeOf(t, museExecUnit).IsRegular())
		for _, p := range []string{config.DefaultPath("linux"), osservice.SystemdUnitPath} {
			_, err := os.Lstat(p)
			require.ErrorIs(t, err, fs.ErrNotExist, "no engine service: %s", p)
		}
	})

	t.Run("an engine service makes it not recognized", func(t *testing.T) {
		must(t, os.MkdirAll(filepath.Dir(config.DefaultPath("linux")), 0o755))
		must(t, os.WriteFile(config.DefaultPath("linux"), []byte("{}"), 0o600))
		notRecognizedBy(t, m)
		must(t, os.RemoveAll(filepath.Dir(config.DefaultPath("linux"))))
	})

	t.Run("a fresh computer is init's to repair", func(t *testing.T) {
		// Muse's folders as the host leaves them: group-writable anchor,
		// bin/ and binary, and no engine folder yet.
		must(t, os.Chmod(l.anchor, 0o775|fs.ModeSetgid)) // as the kept folder's setgid leaves it
		must(t, os.Chmod(l.bin, 0o775))
		must(t, os.Chmod(l.binary, 0o775))
		_, err := m.Check()
		var fe *bothostspec.FactError
		require.ErrorAs(t, err, &fe)
		require.Equal(t, bothostspec.RepairGroupOtherWrite, fe.Repair)
		require.Equal(t, l.anchor, fe.Path)

		host, err := setup.RecognizeBotHost(repairHost{m: m}, notes, true)
		must(t, err)
		require.Equal(t, museName, host.Name)
		require.Equal(t, l.anchor, host.Anchor)
		for _, p := range []string{l.anchor, l.bin, l.binary} {
			require.Zero(t, modeOf(t, p).Perm()&groupOtherWrite, "%s: go-w removed", p)
			require.Contains(t, notes.String(), p)
		}
		// The engine folder was made in the setgid kept folder's tree: its
		// mode is 0700 exactly, the inherited setgid cleared.
		require.NotZero(t, modeOf(t, l.anchor)&fs.ModeSetgid, "the anchor keeps setgid, so a new folder in it inherits it")
		em := modeOf(t, l.engineDir)
		require.True(t, em.IsDir())
		require.Equal(t, fs.FileMode(0o700), em&(fs.ModePerm|fs.ModeSetgid|fs.ModeSetuid|fs.ModeSticky))
		st, err := lstatOS(l.engineDir)
		must(t, err)
		require.Zero(t, st.UID)
	})

	t.Run("recognized", func(t *testing.T) {
		h, err := m.Check()
		must(t, err)
		require.Equal(t, bothostspec.Host{Name: museName, KeptFolder: museKeptFolder, Anchor: l.anchor, EngineDir: l.engineDir, Binary: l.binary}, h)
		got, ok := m.Recognize()
		require.True(t, ok)
		require.Equal(t, h, got)
		require.Equal(t, filepath.Join(l.engineDir, "engine.json"), h.ConfigPath())
		require.False(t, engine.StrictRoot(0, got))
	})

	t.Run("recognized by the running binary", func(t *testing.T) {
		// The installed binary run for real: /proc/self/exe is the anchor's.
		cmd := exec.Command(l.binary, "-test.run=^TestMuseRootHelper$", "-test.v")
		cmd.Env = append(os.Environ(), helperEnv+"=1", rootEnv+"=")
		out, err := cmd.CombinedOutput()
		require.NoError(t, err, string(out))
		require.Contains(t, string(out), "HELPER recognized "+l.anchor)
		require.Contains(t, string(out), "HELPER config "+filepath.Join(l.engineDir, "engine.json"))
		// This test binary is not the anchor's: it is no bot computer's
		// process, with every marker holding.
		_, err = New().Check()
		var fe *bothostspec.FactError
		require.ErrorAs(t, err, &fe)
		require.Contains(t, fe.Problem, "not the running binary")
	})

	t.Run("a binary others could replace is refused above the anchor too", func(t *testing.T) {
		must(t, osservice.CheckBinaryFrom(l.anchor, l.binary, lstatOS))
		// Walked to /, the kept folder (group-writable, not root's) refuses.
		err := osservice.CheckBinaryFrom("", l.binary, lstatOS)
		require.ErrorContains(t, err, museKeptFolder)
		must(t, os.Chmod(l.bin, 0o775))
		err = osservice.CheckBinaryFrom(l.anchor, l.binary, lstatOS)
		require.ErrorContains(t, err, "writable by group or others")
		must(t, os.Chmod(l.bin, 0o755))
		must(t, osservice.CheckBinaryFrom(l.anchor, l.binary, lstatOS))
	})

	t.Run("hand-off files and trust.d are walked from the anchor", func(t *testing.T) {
		configPath := filepath.Join(l.engineDir, "engine.json")
		agents := filepath.Join(l.engineDir, "agents")
		must(t, os.Mkdir(agents, 0o700))
		cred := filepath.Join(agents, "bot.url")
		must(t, os.WriteFile(cred, []byte("postgres://agent:secret@db.example.com:5432/app\n"), 0o600))

		// From /, the group-writable kept folder above refuses both.
		_, err := handofffiles.OpenRootFiles("", configPath, cred)
		require.ErrorContains(t, err, "is refused")
		files, err := handofffiles.OpenRootFiles(l.anchor, configPath, cred)
		must(t, err)
		dsn, err := files.ReadCredential()
		must(t, err)
		require.Equal(t, "postgres://agent:secret@db.example.com:5432/app", dsn)
		files.Close()

		_, _, err = trustdir.Open(configPath, true)
		require.Error(t, err, "walked from /, trust.d is refused")
		trustdir.UseAnchor(func() string { return l.anchor })
		t.Cleanup(func() { trustdir.UseAnchor(nil) })
		d, owner, err := trustdir.Open(configPath, true)
		must(t, err)
		must(t, d.Close())
		require.Zero(t, owner)
		require.Equal(t, fs.FileMode(0o700), modeOf(t, trustdir.Path(configPath)).Perm())
		ops, refused := trustdir.Load(configPath)
		require.Empty(t, ops)
		require.Empty(t, refused)
		trustdir.UseAnchor(nil)
		must(t, os.RemoveAll(agents))
		must(t, os.RemoveAll(trustdir.Path(configPath)))
	})

	t.Run("removal empties the engine folder and nothing else", func(t *testing.T) {
		victim := t.TempDir()
		must(t, os.WriteFile(filepath.Join(victim, "keep"), []byte("x"), 0o600))
		must(t, os.MkdirAll(filepath.Join(l.engineDir, "state", "deep", "er"), 0o700))
		must(t, os.WriteFile(filepath.Join(l.engineDir, "engine.json"), []byte("{}"), 0o600))
		must(t, os.WriteFile(filepath.Join(l.engineDir, "state", "deep", "er", "f"), []byte("x"), 0o600))
		// Links inside are unlinked, never followed: one to a folder outside
		// the engine folder, one to bin/.
		must(t, os.Symlink(victim, filepath.Join(l.engineDir, "state", "out")))
		must(t, os.Symlink(l.bin, filepath.Join(l.engineDir, "tobin")))

		anchor, err := osservice.OpenTrustedDirFrom(l.anchor, l.anchor, 0, false)
		must(t, err)
		defer anchor.Close()

		// A folder that is not 0700 is refused, nothing deleted.
		must(t, os.Chmod(l.engineDir, 0o770))
		require.ErrorContains(t, anchor.EmptyRootDir(engineDirName), "so it stays")
		_, err = os.Lstat(filepath.Join(l.engineDir, "engine.json"))
		must(t, err)

		// 0700 with a setgid bit, as a setgid parent leaves it, is emptied.
		must(t, os.Chmod(l.engineDir, 0o700|fs.ModeSetgid))
		must(t, anchor.EmptyRootDir(engineDirName))
		left, err := os.ReadDir(l.engineDir)
		must(t, err)
		require.Empty(t, left)
		require.True(t, modeOf(t, l.engineDir).IsDir(), "the engine folder itself stays")
		_, err = os.Lstat(l.binary)
		must(t, err)
		_, err = os.Lstat(filepath.Join(victim, "keep"))
		must(t, err)
		bins, err := os.ReadDir(l.bin)
		must(t, err)
		require.Len(t, bins, 1, "bin/ keeps its binary")
		must(t, os.Chmod(l.engineDir, 0o700))
		_, err = m.Check()
		must(t, err)
	})

	t.Run("a replacement computer keeps the recognition and the engine folder", func(t *testing.T) {
		must(t, os.WriteFile(filepath.Join(l.engineDir, "engine.json"), []byte("{}"), 0o600))
		// What a replacement loses: /etc/basalt, root's own state, /run.
		must(t, os.MkdirAll("/etc/basalt", 0o755))
		must(t, os.MkdirAll("/root/.config/basalt", 0o700))
		t.Cleanup(func() { _ = os.RemoveAll("/root/.config/basalt") })
		must(t, os.RemoveAll("/etc/basalt"))
		must(t, os.RemoveAll("/root/.config/basalt"))
		removeMarkers(t)
		notRecognizedBy(t, m)
		// The new computer's markers come back at boot.
		museMarkers(t)
		h, err := m.Check()
		must(t, err)
		require.Equal(t, l.engineDir, h.EngineDir)
		raw, err := os.ReadFile(filepath.Join(l.engineDir, "engine.json"))
		must(t, err)
		require.Equal(t, "{}", string(raw))
		require.Equal(t, fs.FileMode(0o700), modeOf(t, l.engineDir).Perm())
	})

	t.Run("an unrecognized root computer stays strict", func(t *testing.T) {
		// Each marker missing on its own: not recognized, never a fact error.
		for name, undo := range map[string]func() func(){
			"runtime folder": func() func() {
				must(t, os.Remove(museRuntimeDir))
				return func() { must(t, os.Mkdir(museRuntimeDir, 0o755)) }
			},
			"command unit": func() func() {
				must(t, os.Rename(museExecUnit, museExecUnit+".off"))
				return func() { must(t, os.Rename(museExecUnit+".off", museExecUnit)) }
			},
			"image id": func() func() {
				raw, err := os.ReadFile(usrOSRelease)
				must(t, err)
				must(t, os.WriteFile(usrOSRelease, bytes.ReplaceAll(raw, []byte("hatch-image"), []byte("other-image")), 0o644))
				return func() { must(t, os.WriteFile(usrOSRelease, raw, 0o644)) }
			},
			"runtime folder a link": func() func() {
				must(t, os.Remove(museRuntimeDir))
				must(t, os.Symlink("/tmp", museRuntimeDir))
				return func() { must(t, os.Remove(museRuntimeDir)); must(t, os.Mkdir(museRuntimeDir, 0o755)) }
			},
		} {
			restore := undo()
			notRecognizedBy(t, m)
			// init's loop ends with no host and no error: every strict rule
			// of a root run then applies and the key is refused (KEY_ERROR).
			host, err := setup.RecognizeBotHost(repairHost{m: m}, io.Discard, true)
			require.NoError(t, err, name)
			require.False(t, host.Recognized(), name)
			p := NewProcess(m)
			require.False(t, p.Host().Recognized(), name)
			require.True(t, engine.StrictRoot(0, p.Host()), name)
			require.Empty(t, p.EngineConfig(), name)
			restore()
		}
		_, err := m.Check()
		must(t, err)

		// The markers hold and a folder fails: init ends, naming KEY_ERROR.
		must(t, os.Chown(l.anchor, 65534, 65534))
		_, err = setup.RecognizeBotHost(repairHost{m: m}, io.Discard, true)
		require.ErrorContains(t, err, "KEY_ERROR")
		require.ErrorIs(t, err, bothostspec.ErrNotRecognized)
		must(t, os.Chown(l.anchor, 0, 0))
		_, err = m.Check()
		must(t, err)
	})
}

// TestMuseRootHelper runs inside the installed binary (the test binary
// copied to the anchor's bin/) and says what the adapter, over this
// computer's own facts, recognizes.
func TestMuseRootHelper(t *testing.T) {
	if os.Getenv(helperEnv) != "1" || os.Geteuid() != 0 {
		t.Skip("run by TestMuseAdapterAsRoot")
	}
	p := NewProcess(New())
	h := p.Host()
	if !h.Recognized() {
		t.Logf("HELPER not recognized")
		return
	}
	t.Logf("HELPER recognized %s", h.Anchor)
	t.Logf("HELPER config %s", p.EngineConfig())
}
