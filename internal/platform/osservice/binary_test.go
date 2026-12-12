package osservice_test

import (
	"os"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/servicespec"
	"github.com/basaltdbhq/basaltdb/internal/platform/osservice"
)

// fakeStat serves lstat from a map; a missing path does not exist.
func fakeStat(files map[string]osservice.FileStat) osservice.StatFunc {
	return func(path string) (osservice.FileStat, error) {
		st, ok := files[path]
		if !ok {
			return osservice.FileStat{}, os.ErrNotExist
		}
		return st, nil
	}
}

func rootDir(perm os.FileMode) osservice.FileStat { return osservice.FileStat{Mode: os.ModeDir | perm} }

func TestCheckBinary(t *testing.T) {
	t.Parallel()
	const person = 501
	protected := map[string]osservice.FileStat{
		"/":                         rootDir(0o755),
		"/usr":                      rootDir(0o755),
		"/usr/local":                rootDir(0o755),
		"/usr/local/libexec":        rootDir(0o755),
		"/usr/local/libexec/basalt": {Mode: 0o755},
	}
	with := func(path string, st osservice.FileStat) map[string]osservice.FileStat {
		out := map[string]osservice.FileStat{}
		for k, v := range protected {
			out[k] = v
		}
		out[path] = st
		return out
	}
	for _, tc := range []struct {
		name  string
		files map[string]osservice.FileStat
		want  string
	}{
		{name: "root-owned and protected", files: protected},
		{name: "root:admin group that cannot write", files: with("/usr/local/libexec", osservice.FileStat{Mode: os.ModeDir | 0o755})},
		{name: "root-owned symlink", files: with("/usr/local/libexec/basalt", osservice.FileStat{Mode: os.ModeSymlink | 0o777})},
		{
			name:  "binary owned by the person",
			files: with("/usr/local/libexec/basalt", osservice.FileStat{UID: person, Mode: 0o755}),
			want:  "/usr/local/libexec/basalt is owned by uid 501, not root",
		},
		{
			name:  "group-writable binary",
			files: with("/usr/local/libexec/basalt", osservice.FileStat{Mode: 0o775}),
			want:  "/usr/local/libexec/basalt is writable by group or others (mode 0775)",
		},
		{
			name:  "Homebrew directory owned by the person (Intel Mac)",
			files: with("/usr/local/libexec", osservice.FileStat{UID: person, Mode: os.ModeDir | 0o775}),
			want:  "/usr/local/libexec is owned by uid 501, not root",
		},
		{
			name:  "group-writable directory",
			files: with("/usr/local", rootDir(0o775)),
			want:  "/usr/local is writable by group or others (mode 0775)",
		},
		{
			name:  "world-writable sticky directory",
			files: with("/usr", rootDir(os.ModeSticky|0o777)),
			want:  "/usr is writable by group or others",
		},
		{
			name:  "person-owned symlink",
			files: with("/usr/local/libexec/basalt", osservice.FileStat{UID: person, Mode: os.ModeSymlink | 0o777}),
			want:  "owned by uid 501",
		},
		{
			name:  "not a regular file",
			files: with("/usr/local/libexec/basalt", rootDir(0o755)),
			want:  "is not a regular file",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := osservice.CheckBinaryFrom("", "/usr/local/libexec/basalt", fakeStat(tc.files))
			if tc.want == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tc.want)
			require.ErrorContains(t, err, "run basalt init again")
			require.NotContains(t, err.Error(), "sudo", "no message tells the person or the agent to run sudo")
		})
	}
}

func TestCheckBinaryMissingOrRelative(t *testing.T) {
	t.Parallel()
	require.ErrorIs(t, osservice.CheckBinaryFrom("", "/opt/basalt", fakeStat(nil)), os.ErrNotExist)
	require.ErrorContains(t, osservice.CheckBinaryFrom("", "basalt", fakeStat(nil)), "must be absolute")
}

// The install checks the binary before it plans a single step.
func TestInstallPlanRefusesUnprotectedBinary(t *testing.T) {
	t.Parallel()
	for _, spec := range []servicespec.Spec{linuxSpec(), darwinSpec()} {
		sys := newFake()
		sys.binaryErr = os.ErrPermission
		steps, err := osservice.InstallPlan(t.Context(), sys, spec)
		require.ErrorIs(t, err, os.ErrPermission)
		require.Empty(t, steps)
		require.Empty(t, sys.ran)
	}
}

// On a recognized bot computer the walk ends at the anchor: the binary,
// bin/ and the anchor must be root's and writable by no group and no
// other; the host's folders above it (a group-writable kept folder) are
// not checked. A binary outside the anchor walks to / as before.
func TestCheckBinaryFromAnchor(t *testing.T) {
	t.Parallel()
	const anchor = "/home/hatch/basalt"
	kept := map[string]osservice.FileStat{
		"/":                         rootDir(0o755),
		"/home":                     rootDir(0o755),
		"/home/hatch":               {UID: 0, Mode: os.ModeDir | os.ModeSetgid | 0o770},
		anchor:                      rootDir(0o755),
		anchor + "/bin":             rootDir(0o755),
		anchor + "/bin/basalt":      {Mode: 0o755},
		"/home/hatch/other/basalt":  {Mode: 0o755},
		"/home/hatch/other":         rootDir(0o755),
		anchor + "/basalt-engine":   rootDir(0o700),
		anchor + "/bin/basalt-link": {Mode: os.ModeSymlink | 0o777},
	}
	with := func(path string, st osservice.FileStat) map[string]osservice.FileStat {
		out := map[string]osservice.FileStat{}
		for k, v := range kept {
			out[k] = v
		}
		out[path] = st
		return out
	}
	for _, tc := range []struct {
		name, anchor, binary string
		files                map[string]osservice.FileStat
		want                 string
	}{
		{name: "protected below the anchor", anchor: anchor, binary: anchor + "/bin/basalt", files: kept},
		{name: "a clean anchor with a trailing slash", anchor: anchor + "/", binary: anchor + "/bin/basalt", files: kept},
		{name: "a root-owned link below the anchor", anchor: anchor, binary: anchor + "/bin/basalt-link", files: kept},
		{
			name: "a group-writable anchor", anchor: anchor, binary: anchor + "/bin/basalt",
			files: with(anchor, rootDir(0o775)), want: anchor + " is writable by group or others (mode 0775)",
		},
		{
			name: "a group-writable bin", anchor: anchor, binary: anchor + "/bin/basalt",
			files: with(anchor+"/bin", rootDir(0o770)), want: anchor + "/bin is writable by group or others (mode 0770)",
		},
		{
			name: "a binary others may write", anchor: anchor, binary: anchor + "/bin/basalt",
			files: with(anchor+"/bin/basalt", osservice.FileStat{Mode: 0o757}), want: "is writable by group or others (mode 0757)",
		},
		{
			name: "a binary another user owns", anchor: anchor, binary: anchor + "/bin/basalt",
			files: with(anchor+"/bin/basalt", osservice.FileStat{UID: 1000, Mode: 0o755}), want: "is owned by uid 1000, not root",
		},
		{
			name: "an anchor that is a link", anchor: anchor, binary: anchor + "/bin/basalt",
			files: with(anchor, osservice.FileStat{Mode: os.ModeSymlink | 0o777}), want: anchor + " is not a real folder",
		},
		{
			name: "a binary outside the anchor walks to /", anchor: anchor, binary: "/home/hatch/other/basalt",
			files: kept, want: "/home/hatch is writable by group or others (mode 0770)",
		},
		{
			name: "a folder that only shares the anchor's prefix walks to /", anchor: "/home/hatch/bas", binary: anchor + "/bin/basalt",
			files: kept, want: "/home/hatch is writable by group or others (mode 0770)",
		},
		{
			name: "no anchor walks to /", binary: anchor + "/bin/basalt",
			files: kept, want: "/home/hatch is writable by group or others (mode 0770)",
		},
	} {
		err := osservice.CheckBinaryFrom(tc.anchor, tc.binary, fakeStat(tc.files))
		if tc.want == "" {
			require.NoError(t, err, tc.name)
			continue
		}
		require.ErrorContains(t, err, tc.want, tc.name)
	}
	// The bot computer's error names the anchor and the fix.
	err := osservice.CheckBinaryFrom(anchor, anchor+"/bin/basalt", fakeStat(with(anchor, rootDir(0o775))))
	require.ErrorContains(t, err, "on this bot computer the engine runs "+anchor+"/bin/basalt as root")
	require.ErrorContains(t, err, "chmod go-w")
	require.NotContains(t, err.Error(), "administrator dialog")
}
