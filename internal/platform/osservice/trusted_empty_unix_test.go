//go:build unix

package osservice

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// emptyTree is an anchor with bin/basalt and an engine folder (root's
// stand-in, 0700) holding the engine's files, folders and links to a
// file and a folder outside it.
type emptyTree struct {
	anchor, engine, binary, outFile, outDir string
}

func newEmptyTree(t *testing.T) emptyTree {
	t.Helper()
	tr := newAnchorTree(t)
	et := emptyTree{anchor: tr.anchor, engine: tr.engine, binary: filepath.Join(tr.anchor, "bin", "basalt")}
	write := func(p string) {
		require.NoError(t, os.MkdirAll(filepath.Dir(p), 0o700))
		require.NoError(t, os.WriteFile(p, []byte("x"), 0o600))
	}
	write(et.binary)
	for _, p := range []string{
		"engine.json.lock", "agents/bot.url", "agents/bot.url.secret", "trust.d/db.pem",
		"state/channel.json", "state/crash/01a1f78c-52b8-7c3a-9f00-0000000000e1.json", "run/start.lock",
	} {
		write(filepath.Join(et.engine, p))
	}
	et.outFile = filepath.Join(tr.kept, "outside.txt")
	et.outDir = filepath.Join(tr.kept, "outside")
	write(et.outFile)
	write(filepath.Join(et.outDir, "keep.txt"))
	require.NoError(t, os.Symlink(et.outFile, filepath.Join(et.engine, "state", "file-link")))
	require.NoError(t, os.Symlink(et.outDir, filepath.Join(et.engine, "run", "dir-link")))
	require.NoError(t, os.Chmod(et.engine, 0o700))
	return et
}

func openAnchor(t *testing.T, anchor string) *TrustedDir {
	t.Helper()
	d, err := OpenTrustedDirFrom(anchor, anchor, keepID, false)
	require.NoError(t, err)
	t.Cleanup(func() { _ = d.Close() })
	return d
}

// Everything in the engine folder goes, links unlinked and never followed;
// the folder itself, bin/ with the binary, and what the links pointed at
// stay.
func TestEmptyRootDirDeletesOnlyTheEngineFolder(t *testing.T) {
	et := newEmptyTree(t)
	require.NoError(t, openAnchor(t, et.anchor).EmptyRootDir(filepath.Base(et.engine)))

	entries, err := os.ReadDir(et.engine)
	require.NoError(t, err)
	require.Empty(t, entries, "the engine folder is emptied")
	fi, err := os.Lstat(et.engine)
	require.NoError(t, err)
	require.True(t, fi.IsDir())
	require.Equal(t, os.FileMode(0o700), fi.Mode().Perm(), "the folder stays, root's 0700")

	require.FileExists(t, et.binary, "bin/ and the binary stay")
	require.FileExists(t, et.outFile, "a link's target file is not followed")
	require.FileExists(t, filepath.Join(et.outDir, "keep.txt"), "a link's target folder is not followed")
	names, err := os.ReadDir(et.anchor)
	require.NoError(t, err)
	require.Len(t, names, 2, "the anchor keeps bin/ and the engine folder")
}

// An engine folder that is a link, not 0700, or not root's is refused and
// nothing is deleted.
func TestEmptyRootDirRefusals(t *testing.T) {
	t.Run("a link", func(t *testing.T) {
		et := newEmptyTree(t)
		moved := et.engine + ".real"
		require.NoError(t, os.Rename(et.engine, moved))
		require.NoError(t, os.Symlink(moved, et.engine))
		err := openAnchor(t, et.anchor).EmptyRootDir(filepath.Base(et.engine))
		require.ErrorContains(t, err, "a symlink is refused")
		require.FileExists(t, filepath.Join(moved, "state", "channel.json"))
	})
	t.Run("not a folder", func(t *testing.T) {
		et := newEmptyTree(t)
		require.NoError(t, os.RemoveAll(et.engine))
		require.NoError(t, os.WriteFile(et.engine, []byte("x"), 0o600))
		err := openAnchor(t, et.anchor).EmptyRootDir(filepath.Base(et.engine))
		require.ErrorContains(t, err, "is not a directory")
		require.FileExists(t, et.engine)
	})
	t.Run("mode 0755", func(t *testing.T) {
		et := newEmptyTree(t)
		require.NoError(t, os.Chmod(et.engine, 0o755))
		err := openAnchor(t, et.anchor).EmptyRootDir(filepath.Base(et.engine))
		require.ErrorContains(t, err, "has mode 0755, not 0700")
		require.FileExists(t, filepath.Join(et.engine, "state", "channel.json"))
	})
	t.Run("not root's", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root owns the test's folders")
		}
		et := newEmptyTree(t)
		d := openAnchor(t, et.anchor)
		rootOnly(t)
		err := d.EmptyRootDir(filepath.Base(et.engine))
		require.ErrorContains(t, err, "not root, so it stays")
		require.FileExists(t, filepath.Join(et.engine, "state", "channel.json"))
	})
	t.Run("not a plain name", func(t *testing.T) {
		et := newEmptyTree(t)
		err := openAnchor(t, et.anchor).EmptyRootDir("../anchor")
		require.ErrorContains(t, err, "is not a file name")
		require.FileExists(t, et.binary)
	})
}
