//go:build unix

package osservice

import (
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// anchorTree is a kept folder writable by group and others, as a host
// keeps it, an anchor in it only the test user (root's stand-in) can
// change, and an engine folder with a config in the anchor.
type anchorTree struct {
	kept, anchor, engine, config string
}

func newAnchorTree(t *testing.T) anchorTree {
	t.Helper()
	base := realTempDir(t)
	tr := anchorTree{kept: filepath.Join(base, "kept")}
	tr.anchor = filepath.Join(tr.kept, "anchor")
	tr.engine = filepath.Join(tr.anchor, "engine")
	tr.config = filepath.Join(tr.engine, "engine.json")
	require.NoError(t, os.MkdirAll(tr.engine, 0o700))
	require.NoError(t, os.Chmod(tr.anchor, 0o755))
	require.NoError(t, os.WriteFile(tr.config, []byte("{}"), 0o600))
	// The kept folder is the host's: group-writable, which the walk from /
	// refuses.
	require.NoError(t, os.Chmod(tr.kept, 0o770))
	return tr
}

func readAll(t *testing.T, f *os.File) string {
	t.Helper()
	defer f.Close()
	raw, err := io.ReadAll(f)
	require.NoError(t, err)
	return string(raw)
}

// With no anchor the walk is unchanged: it starts at / and refuses the
// group-writable kept folder, for the file read, the directory and the
// port alike.
func TestTrustedWalkUnchangedWithoutAnchor(t *testing.T) {
	tr := newAnchorTree(t)
	refused := tr.kept + " is writable by group or others"

	_, err := OpenTrustedFile("", tr.config, keepID)
	require.ErrorContains(t, err, refused)
	_, err = OpenTrustedDirFrom("", tr.engine, keepID, false)
	require.ErrorContains(t, err, refused)
	_, err = OpenTrustedDirFrom("", tr.engine, keepID, true)
	require.ErrorContains(t, err, refused)
	_, err = OpenTrustedDirPort("", tr.engine, keepID, false)
	require.ErrorContains(t, err, refused)
}

// With an anchor the walk to a path below it starts at the anchor: the
// kept folder above is not checked, and everything below is.
func TestTrustedWalkFromAnchor(t *testing.T) {
	tr := newAnchorTree(t)

	f, err := OpenTrustedFile(tr.anchor, tr.config, keepID)
	require.NoError(t, err)
	require.Equal(t, "{}", readAll(t, f))

	d, err := OpenTrustedDirFrom(tr.anchor, tr.engine, keepID, false)
	require.NoError(t, err)
	require.NoError(t, d.Close())

	d, err = OpenTrustedDirFrom(tr.anchor, tr.anchor, keepID, false)
	require.NoError(t, err)
	require.NoError(t, d.Close())

	p, err := OpenTrustedDirPort(tr.anchor, tr.engine, keepID, false)
	require.NoError(t, err)
	require.NoError(t, p.Close())

	// create makes missing folders below the anchor, 0700.
	agents := filepath.Join(tr.engine, "state", "agents")
	d, err = OpenTrustedDirFrom(tr.anchor, agents, keepID, true)
	require.NoError(t, err)
	require.NoError(t, d.Close())
	for _, dir := range []string{filepath.Dir(agents), agents} {
		fi, err := os.Lstat(dir)
		require.NoError(t, err)
		require.True(t, fi.IsDir())
		require.Equal(t, os.FileMode(0o700), fi.Mode().Perm(), dir)
	}

	// A trailing slash or dot names the same paths.
	f, err = OpenTrustedFile(tr.anchor+"/", tr.engine+"/./engine.json", keepID)
	require.NoError(t, err)
	require.NoError(t, f.Close())
}

// Below the anchor every rule still holds.
func TestTrustedWalkFromAnchorKeepsRules(t *testing.T) {
	tr := newAnchorTree(t)

	require.NoError(t, os.Chmod(tr.engine, 0o770))
	_, err := OpenTrustedFile(tr.anchor, tr.config, keepID)
	require.ErrorContains(t, err, tr.engine+" is writable by group or others")
	require.NoError(t, os.Chmod(tr.engine, 0o700))

	// A link below the anchor that root does not own is refused (as root,
	// a root-owned one reached through root-only folders is followed, as
	// on the walk from /).
	if os.Geteuid() != 0 {
		other := filepath.Join(tr.anchor, "other")
		require.NoError(t, os.Mkdir(other, 0o700))
		require.NoError(t, os.Symlink(other, filepath.Join(tr.engine, "link")))
		_, err = OpenTrustedDirFrom(tr.anchor, filepath.Join(tr.engine, "link"), keepID, false)
		require.ErrorContains(t, err, "a symlink is refused")
	}

	require.NoError(t, os.Symlink(tr.config, filepath.Join(tr.engine, "config-link")))
	_, err = OpenTrustedFile(tr.anchor, filepath.Join(tr.engine, "config-link"), keepID)
	require.ErrorContains(t, err, "is a symlink, which is refused")
}

// The anchor itself is checked: writable by group or others, owned by the
// trusted owner rather than root, or a link, it is refused.
func TestTrustedWalkAnchorChecked(t *testing.T) {
	t.Run("group-writable", func(t *testing.T) {
		tr := newAnchorTree(t)
		require.NoError(t, os.Chmod(tr.anchor, 0o775))
		_, err := OpenTrustedFile(tr.anchor, tr.config, keepID)
		require.ErrorContains(t, err, tr.anchor+" is writable by group or others")
		_, err = OpenTrustedDirFrom(tr.anchor, tr.engine, keepID, true)
		require.ErrorContains(t, err, tr.anchor+" is writable by group or others")
	})
	t.Run("owned by the trusted owner", func(t *testing.T) {
		tr := newAnchorTree(t)
		ownedBy(t, tr.anchor, 4242)
		_, err := OpenTrustedFile(tr.anchor, tr.config, 4242)
		require.ErrorContains(t, err, tr.anchor+" is owned by uid 4242, not root")
	})
	t.Run("a link", func(t *testing.T) {
		tr := newAnchorTree(t)
		link := filepath.Join(tr.kept, "anchor-link")
		require.NoError(t, os.Symlink(tr.anchor, link))
		_, err := OpenTrustedFile(link, filepath.Join(link, "engine", "engine.json"), keepID)
		require.ErrorContains(t, err, link+" is not a real directory (a symlink is refused)")
	})
	t.Run("a link above it", func(t *testing.T) {
		tr := newAnchorTree(t)
		link := filepath.Join(filepath.Dir(tr.kept), "kept-link")
		require.NoError(t, os.Symlink(tr.kept, link))
		anchor := filepath.Join(link, "anchor")
		_, err := OpenTrustedFile(anchor, filepath.Join(anchor, "engine", "engine.json"), keepID)
		require.ErrorContains(t, err, link+" is not a real directory (a symlink is refused)")
	})
}

// A path outside the anchor, including a sibling whose name only starts
// with the anchor's, gets the walk from /.
func TestTrustedWalkOutsideAnchorIsStrict(t *testing.T) {
	tr := newAnchorTree(t)
	sibling := tr.anchor + "-evil"
	require.NoError(t, os.Mkdir(sibling, 0o700))
	require.NoError(t, os.WriteFile(filepath.Join(sibling, "engine.json"), []byte("{}"), 0o600))

	_, err := OpenTrustedFile(tr.anchor, filepath.Join(sibling, "engine.json"), keepID)
	require.ErrorContains(t, err, tr.kept+" is writable by group or others")
	_, err = OpenTrustedDirFrom(tr.anchor, sibling, keepID, false)
	require.ErrorContains(t, err, tr.kept+" is writable by group or others")
	_, err = OpenTrustedDirFrom(tr.anchor, tr.kept, keepID, false)
	require.ErrorContains(t, err, tr.kept+" is writable by group or others")
}

// A missing anchor is never made, even where its parent would allow it.
func TestTrustedWalkNeverMakesTheAnchor(t *testing.T) {
	base := realTempDir(t)
	anchor := filepath.Join(base, "anchor")
	_, err := OpenTrustedDirFrom(anchor, filepath.Join(anchor, "engine"), keepID, true)
	require.ErrorIs(t, err, os.ErrNotExist)
	_, err = os.Lstat(anchor)
	require.ErrorIs(t, err, os.ErrNotExist)

	// Without the anchor the same call makes both, as before.
	d, err := OpenTrustedDirFrom("", filepath.Join(anchor, "engine"), keepID, true)
	require.NoError(t, err)
	require.NoError(t, d.Close())
}

func TestWalkStart(t *testing.T) {
	cases := []struct{ anchor, path, want string }{
		{"", "/a/b", "/"},
		{"relative", "/a/b", "/"},
		{"/", "/a/b", "/"},
		{"/k/anchor", "/k/anchor", "/k/anchor"},
		{"/k/anchor", "/k/anchor/engine", "/k/anchor"},
		{"/k/anchor/", "/k/anchor/engine", "/k/anchor"},
		{"/k/anchor", "/k/anchor-evil", "/"},
		{"/k/anchor", "/k/anchorx/engine", "/"},
		{"/k/anchor", "/k", "/"},
		{"/k/anchor", "/etc/basalt", "/"},
	}
	for _, tc := range cases {
		require.Equal(t, tc.want, walkStart(tc.anchor, tc.path), "%q %q", tc.anchor, tc.path)
	}
}
