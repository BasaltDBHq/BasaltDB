package bothost

import (
	"errors"
	"fmt"
	"io/fs"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/bothostspec"
)

const (
	testAnchor    = "/home/hatch/basalt"
	testBin       = "/home/hatch/basalt/bin"
	testBinary    = "/home/hatch/basalt/bin/basalt"
	testEngineDir = "/home/hatch/basalt/basalt-engine"
)

// fakeFacts is a computer made of a map of paths. A path missing from
// stats does not exist; one in errs fails with that error.
type fakeFacts struct {
	goos  string
	euid  int
	stats map[string]Stat
	files map[string][]byte
	errs  map[string]error
	exe   Stat
}

func (f *fakeFacts) GOOS() string { return f.goos }
func (f *fakeFacts) Euid() int    { return f.euid }

func (f *fakeFacts) Lstat(path string) (Stat, error) {
	if err, ok := f.errs[path]; ok {
		return Stat{}, err
	}
	st, ok := f.stats[path]
	if !ok {
		return Stat{}, fs.ErrNotExist
	}
	return st, nil
}

func (f *fakeFacts) ReadFile(path string) ([]byte, error) {
	if err, ok := f.errs[path]; ok {
		return nil, err
	}
	data, ok := f.files[path]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return data, nil
}

func (f *fakeFacts) Executable() (Stat, error) { return f.exe, nil }

// museFacts are a Muse computer the adapter recognizes.
func museFacts() *fakeFacts {
	binary := Stat{UID: 0, Mode: 0o755, Dev: 7, Ino: 42}
	return &fakeFacts{
		goos: "linux",
		euid: 0,
		stats: map[string]Stat{
			"/run/hatch": {Mode: fs.ModeDir | 0o755},
			"/etc/systemd/system/hatch-execd.service": {Mode: 0o644},
			testAnchor:    {Mode: fs.ModeDir | 0o755},
			testBin:       {Mode: fs.ModeDir | 0o755},
			testBinary:    binary,
			testEngineDir: {Mode: fs.ModeDir | 0o700},
		},
		files: map[string][]byte{
			"/etc/os-release": []byte("NAME=\"Ubuntu\"\nID=ubuntu\nVERSION_ID=\"24.04\"\nIMAGE_ID=\"hatch-image\"\nIMAGE_VERSION=\"0.1.46\"\n"),
		},
		errs: map[string]error{},
		exe:  binary,
	}
}

func TestMuseRecognized(t *testing.T) {
	h, ok := Muse{Facts: museFacts()}.Recognize()
	require.True(t, ok)
	require.Equal(t, bothostspec.Host{
		Name: "Muse", KeptFolder: "/home/hatch", Anchor: testAnchor,
		EngineDir: testEngineDir, Binary: testBinary,
	}, h)
	require.True(t, h.Recognized())
}

func TestMuseMarkerMissingIsNotRecognized(t *testing.T) {
	cases := map[string]func(f *fakeFacts){
		"not linux":           func(f *fakeFacts) { f.goos = "darwin" },
		"not root":            func(f *fakeFacts) { f.euid = 1000 },
		"no os-release":       func(f *fakeFacts) { delete(f.files, "/etc/os-release") },
		"other image":         func(f *fakeFacts) { f.files["/etc/os-release"] = []byte("ID=ubuntu\nIMAGE_ID=other\n") },
		"no IMAGE_ID":         func(f *fakeFacts) { f.files["/etc/os-release"] = []byte("ID=ubuntu\n") },
		"no runtime folder":   func(f *fakeFacts) { delete(f.stats, "/run/hatch") },
		"runtime folder link": func(f *fakeFacts) { f.stats["/run/hatch"] = Stat{Mode: fs.ModeSymlink | 0o777} },
		"runtime folder file": func(f *fakeFacts) { f.stats["/run/hatch"] = Stat{Mode: 0o644} },
		"runtime folder unreadable": func(f *fakeFacts) {
			f.errs["/run/hatch"] = fs.ErrPermission
		},
		"no command unit": func(f *fakeFacts) { delete(f.stats, "/etc/systemd/system/hatch-execd.service") },
		"command unit unreadable": func(f *fakeFacts) {
			f.errs["/etc/systemd/system/hatch-execd.service"] = fs.ErrPermission
		},
		"engine config set up": func(f *fakeFacts) { f.stats["/etc/basalt/engine.json"] = Stat{Mode: 0o600} },
		"engine unit set up": func(f *fakeFacts) {
			f.stats["/etc/systemd/system/basalt-engine.service"] = Stat{Mode: 0o644}
		},
		"engine unit a dangling link": func(f *fakeFacts) {
			f.stats["/etc/systemd/system/basalt-engine.service"] = Stat{Mode: fs.ModeSymlink | 0o777}
		},
		"engine config unreadable": func(f *fakeFacts) {
			f.errs["/etc/basalt/engine.json"] = fs.ErrPermission
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			f := museFacts()
			change(f)
			h, err := Muse{Facts: f}.Check()
			require.ErrorIs(t, err, bothostspec.ErrNotRecognized)
			var fe *bothostspec.FactError
			require.False(t, errors.As(err, &fe), "a marker is not a folder fact")
			require.Equal(t, bothostspec.Host{}, h)
			_, ok := Muse{Facts: f}.Recognize()
			require.False(t, ok)
		})
	}
}

func TestMuseCommandUnitMayBeALink(t *testing.T) {
	f := museFacts()
	f.stats["/etc/systemd/system/hatch-execd.service"] = Stat{Mode: fs.ModeSymlink | 0o777}
	_, ok := Muse{Facts: f}.Recognize()
	require.True(t, ok)
}

func TestMuseOSReleaseFallback(t *testing.T) {
	t.Run("usr/lib only when etc is missing", func(t *testing.T) {
		f := museFacts()
		f.files["/usr/lib/os-release"] = f.files["/etc/os-release"]
		delete(f.files, "/etc/os-release")
		_, ok := Muse{Facts: f}.Recognize()
		require.True(t, ok)
	})
	t.Run("etc present without IMAGE_ID does not fall back", func(t *testing.T) {
		f := museFacts()
		f.files["/usr/lib/os-release"] = f.files["/etc/os-release"]
		f.files["/etc/os-release"] = []byte("ID=ubuntu\n")
		_, ok := Muse{Facts: f}.Recognize()
		require.False(t, ok)
	})
	t.Run("etc unreadable does not fall back", func(t *testing.T) {
		f := museFacts()
		f.files["/usr/lib/os-release"] = f.files["/etc/os-release"]
		f.errs["/etc/os-release"] = fs.ErrPermission
		_, ok := Muse{Facts: f}.Recognize()
		require.False(t, ok)
	})
	t.Run("etc a link reads usr/lib without following the link", func(t *testing.T) {
		f := museFacts()
		f.files["/usr/lib/os-release"] = f.files["/etc/os-release"]
		f.errs["/etc/os-release"] = fmt.Errorf("/etc/os-release %w", ErrLink)
		_, ok := Muse{Facts: f}.Recognize()
		require.True(t, ok)
	})
	t.Run("etc a link and usr/lib another image", func(t *testing.T) {
		f := museFacts()
		f.files["/usr/lib/os-release"] = []byte("IMAGE_ID=other\n")
		f.errs["/etc/os-release"] = fmt.Errorf("/etc/os-release %w", ErrLink)
		_, ok := Muse{Facts: f}.Recognize()
		require.False(t, ok)
	})
	t.Run("etc and usr/lib both links", func(t *testing.T) {
		f := museFacts()
		f.errs["/etc/os-release"] = fmt.Errorf("/etc/os-release %w", ErrLink)
		f.errs["/usr/lib/os-release"] = fmt.Errorf("/usr/lib/os-release %w", ErrLink)
		_, ok := Muse{Facts: f}.Recognize()
		require.False(t, ok)
	})
	t.Run("etc a regular file wins over usr/lib", func(t *testing.T) {
		f := museFacts()
		f.files["/etc/os-release"] = []byte("IMAGE_ID=other\n")
		f.files["/usr/lib/os-release"] = []byte("IMAGE_ID=hatch-image\n")
		_, ok := Muse{Facts: f}.Recognize()
		require.False(t, ok)

		f = museFacts()
		f.files["/usr/lib/os-release"] = []byte("IMAGE_ID=other\n")
		_, ok = Muse{Facts: f}.Recognize()
		require.True(t, ok)
	})
	t.Run("etc another read error does not fall back", func(t *testing.T) {
		f := museFacts()
		f.files["/usr/lib/os-release"] = f.files["/etc/os-release"]
		f.errs["/etc/os-release"] = errors.New("input/output error")
		_, ok := Muse{Facts: f}.Recognize()
		require.False(t, ok)
	})
	t.Run("both missing", func(t *testing.T) {
		f := museFacts()
		delete(f.files, "/etc/os-release")
		_, ok := Muse{Facts: f}.Recognize()
		require.False(t, ok)
	})
}

// folderFactRepairs are the folder facts basalt init --remote repairs
// itself: group or other write on the anchor, bin/ and the binary, and a
// missing engine folder. Every other case is RepairNone: a link, another
// owner, a missing anchor or binary, an engine folder with another mode.
var folderFactRepairs = map[string]bothostspec.Repair{
	"anchor group-writable": bothostspec.RepairGroupOtherWrite,
	"bin other-writable":    bothostspec.RepairGroupOtherWrite,
	"binary group-writable": bothostspec.RepairGroupOtherWrite,
	"no engine folder":      bothostspec.RepairMakeEngineDir,
}

func TestMuseFolderFacts(t *testing.T) {
	cases := []struct {
		name    string
		change  func(f *fakeFacts)
		path    string
		problem string
		missing bool
	}{
		{"no anchor", func(f *fakeFacts) { delete(f.stats, testAnchor) }, testAnchor, "does not exist", true},
		{"anchor a link", func(f *fakeFacts) { f.stats[testAnchor] = Stat{Mode: fs.ModeSymlink | 0o777} }, testAnchor, "is a link", false},
		{"anchor a file", func(f *fakeFacts) { f.stats[testAnchor] = Stat{Mode: 0o755} }, testAnchor, "is not a folder", false},
		{"anchor not root's", func(f *fakeFacts) { f.stats[testAnchor] = Stat{UID: 1000, Mode: fs.ModeDir | 0o755} }, testAnchor, "owned by uid 1000", false},
		{"anchor group-writable", func(f *fakeFacts) { f.stats[testAnchor] = Stat{Mode: fs.ModeDir | fs.ModeSetgid | 0o2775} }, testAnchor, "writable by group or others", false},
		{"anchor unreadable", func(f *fakeFacts) { f.errs[testAnchor] = fs.ErrPermission }, testAnchor, "cannot be read", false},
		{"no bin", func(f *fakeFacts) { delete(f.stats, testBin) }, testBin, "does not exist", true},
		{"bin other-writable", func(f *fakeFacts) { f.stats[testBin] = Stat{Mode: fs.ModeDir | 0o757} }, testBin, "writable by group or others", false},
		{"no binary", func(f *fakeFacts) { delete(f.stats, testBinary) }, testBinary, "does not exist", true},
		{"binary a link", func(f *fakeFacts) { f.stats[testBinary] = Stat{Mode: fs.ModeSymlink | 0o777, Dev: 7, Ino: 42} }, testBinary, "is a link", false},
		{"binary a folder", func(f *fakeFacts) { f.stats[testBinary] = Stat{Mode: fs.ModeDir | 0o755, Dev: 7, Ino: 42} }, testBinary, "not a regular file", false},
		{"binary not root's", func(f *fakeFacts) { f.stats[testBinary] = Stat{UID: 5, Mode: 0o755, Dev: 7, Ino: 42} }, testBinary, "owned by uid 5", false},
		{"binary group-writable", func(f *fakeFacts) { f.stats[testBinary] = Stat{Mode: 0o775, Dev: 7, Ino: 42} }, testBinary, "writable by group or others", false},
		{"binary another inode", func(f *fakeFacts) { f.exe = Stat{Dev: 7, Ino: 43} }, testBinary, "not the running binary", false},
		{"binary another device", func(f *fakeFacts) { f.exe = Stat{Dev: 8, Ino: 42} }, testBinary, "not the running binary", false},
		{"no engine folder", func(f *fakeFacts) { delete(f.stats, testEngineDir) }, testEngineDir, "does not exist", true},
		{"engine folder a link", func(f *fakeFacts) { f.stats[testEngineDir] = Stat{Mode: fs.ModeSymlink | 0o777} }, testEngineDir, "is a link", false},
		{"engine folder a file", func(f *fakeFacts) { f.stats[testEngineDir] = Stat{Mode: 0o700} }, testEngineDir, "is not a folder", false},
		{"engine folder not root's", func(f *fakeFacts) { f.stats[testEngineDir] = Stat{UID: 1, Mode: fs.ModeDir | 0o700} }, testEngineDir, "owned by uid 1", false},
		{"engine folder 0755", func(f *fakeFacts) { f.stats[testEngineDir] = Stat{Mode: fs.ModeDir | 0o755} }, testEngineDir, "has mode 0755, not 0700", false},
		{"engine folder 0750", func(f *fakeFacts) { f.stats[testEngineDir] = Stat{Mode: fs.ModeDir | 0o750} }, testEngineDir, "has mode 0750, not 0700", false},
		{"engine folder sticky", func(f *fakeFacts) { f.stats[testEngineDir] = Stat{Mode: fs.ModeDir | fs.ModeSticky | 0o700} }, testEngineDir, "not 0700", false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := museFacts()
			tc.change(f)
			h, err := Muse{Facts: f}.Check()
			require.Equal(t, bothostspec.Host{}, h)
			require.ErrorIs(t, err, bothostspec.ErrNotRecognized)
			var fe *bothostspec.FactError
			require.True(t, errors.As(err, &fe), "%v", err)
			require.Equal(t, tc.path, fe.Path)
			require.Contains(t, fe.Problem, tc.problem)
			require.Equal(t, tc.missing, fe.Missing)
			require.Equal(t, folderFactRepairs[tc.name], fe.Repair, "only these facts are init's to repair")
			require.NotEmpty(t, fe.Fix)
			require.Equal(t, "Muse", fe.Host)
			_, ok := Muse{Facts: f}.Recognize()
			require.False(t, ok)
		})
	}
}

func TestMuseFactFixes(t *testing.T) {
	f := museFacts()
	delete(f.stats, testBinary)
	_, err := Muse{Facts: f}.Check()
	require.ErrorContains(t, err, "install basalt as /home/hatch/basalt/bin/basalt")

	f = museFacts()
	f.stats[testAnchor] = Stat{Mode: fs.ModeDir | 0o775}
	_, err = Muse{Facts: f}.Check()
	require.ErrorContains(t, err, "chmod go-w /home/hatch/basalt")
}

func TestMuseEngineFolderSetgidIgnored(t *testing.T) {
	f := museFacts()
	f.stats[testEngineDir] = Stat{Mode: fs.ModeDir | fs.ModeSetgid | 0o700}
	_, ok := Muse{Facts: f}.Recognize()
	require.True(t, ok)
}
