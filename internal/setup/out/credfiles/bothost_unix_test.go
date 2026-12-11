//go:build unix

package credfiles_test

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/bothostspec"
	"github.com/basaltdbhq/basaltdb/internal/setup/out/credfiles"
)

// realTempDir is a test folder reached with no link on the way (macOS's
// /var is one), as the repairs open from / without following a link.
func realTempDir(t *testing.T) string {
	t.Helper()
	dir, err := filepath.EvalSymlinks(t.TempDir())
	require.NoError(t, err)
	return dir
}

func writeRepair(path string) bothostspec.FactError {
	return bothostspec.FactError{Path: path, Problem: "is writable by group or others", Repair: bothostspec.RepairGroupOtherWrite}
}

func perm(t *testing.T, path string) os.FileMode {
	t.Helper()
	fi, err := os.Lstat(path)
	require.NoError(t, err)
	return fi.Mode()
}

// init removes group and other write from the anchor, bin/ and the binary,
// and keeps every other bit.
func TestRepairBotHostDropsGroupAndOtherWrite(t *testing.T) {
	t.Parallel()
	anchor := filepath.Join(realTempDir(t), "basalt")
	bin := filepath.Join(anchor, "bin")
	binary := filepath.Join(bin, "basalt")
	require.NoError(t, os.MkdirAll(bin, 0o700))
	require.NoError(t, os.WriteFile(binary, []byte("#!/bin/sh\n"), 0o700))
	require.NoError(t, os.Chmod(anchor, 0o777))
	require.NoError(t, os.Chmod(bin, 0o775))
	require.NoError(t, os.Chmod(binary, 0o757))

	for _, p := range []string{anchor, bin, binary} {
		require.NoError(t, credfiles.RepairBotHost(writeRepair(p)))
	}
	require.Equal(t, os.ModeDir|0o755, perm(t, anchor))
	require.Equal(t, os.ModeDir|0o755, perm(t, bin))
	require.Equal(t, os.FileMode(0o755), perm(t, binary))

	// Already unwritable: nothing changes.
	require.NoError(t, credfiles.RepairBotHost(writeRepair(binary)))
	require.Equal(t, os.FileMode(0o755), perm(t, binary))
}

// A link anywhere on the way, or at the path itself, is refused and never
// followed: the file it names keeps its mode.
func TestRepairBotHostRefusesALink(t *testing.T) {
	t.Parallel()
	root := realTempDir(t)
	target := filepath.Join(root, "target")
	require.NoError(t, os.MkdirAll(filepath.Join(target, "bin"), 0o700))
	require.NoError(t, os.Chmod(target, 0o777))
	anchor := filepath.Join(root, "basalt")
	require.NoError(t, os.Symlink(target, anchor))

	err := credfiles.RepairBotHost(writeRepair(anchor))
	require.ErrorContains(t, err, anchor+" is a link, which is refused")
	err = credfiles.RepairBotHost(writeRepair(filepath.Join(anchor, "bin")))
	require.ErrorContains(t, err, anchor+" is a link, which is refused")
	require.Equal(t, os.ModeDir|0o777, perm(t, target), "the link's target is unchanged")
}

// Only a folder or a regular file.
func TestRepairBotHostRefusesAnotherType(t *testing.T) {
	t.Parallel()
	dir := realTempDir(t)
	fifo := filepath.Join(dir, "fifo")
	require.NoError(t, syscall.Mkfifo(fifo, 0o600))
	require.ErrorContains(t, credfiles.RepairBotHost(writeRepair(fifo)), "is not a folder or a regular file")
}

// init makes the engine folder, mode 0700 exactly: a setgid bit the
// anchor passes on (the host's kept folder is setgid) is cleared.
func TestRepairBotHostMakesTheEngineFolder(t *testing.T) {
	t.Parallel()
	anchor := filepath.Join(realTempDir(t), "basalt")
	require.NoError(t, os.Mkdir(anchor, 0o755))
	// The owner may set setgid on a folder of their own group; where the
	// system refuses, the folder simply has none.
	_ = os.Chmod(anchor, os.ModeSetgid|0o755)
	engineDir := filepath.Join(anchor, "basalt-engine")

	fe := bothostspec.FactError{Path: engineDir, Problem: "does not exist", Missing: true, Repair: bothostspec.RepairMakeEngineDir}
	require.NoError(t, credfiles.RepairBotHost(fe))
	require.Equal(t, os.ModeDir|0o700, perm(t, engineDir), "0700, no setgid")

	// A folder that exists by then is refused, never taken over.
	require.ErrorContains(t, credfiles.RepairBotHost(fe), "appeared while basalt init ran")
}

// The engine folder is made only in an anchor no group or other may write,
// reached without a link.
func TestRepairBotHostEngineFolderNeedsASafeAnchor(t *testing.T) {
	t.Parallel()
	root := realTempDir(t)
	anchor := filepath.Join(root, "basalt")
	require.NoError(t, os.Mkdir(anchor, 0o700))
	require.NoError(t, os.Chmod(anchor, 0o775))
	fe := bothostspec.FactError{Path: filepath.Join(anchor, "basalt-engine"), Missing: true, Repair: bothostspec.RepairMakeEngineDir}
	require.ErrorContains(t, credfiles.RepairBotHost(fe), "is writable by group or others")
	require.NoDirExists(t, fe.Path)

	link := filepath.Join(root, "link")
	require.NoError(t, os.Symlink(anchor, link))
	require.NoError(t, os.Chmod(anchor, 0o755))
	fe.Path = filepath.Join(link, "basalt-engine")
	require.ErrorContains(t, credfiles.RepairBotHost(fe), "is a link, which is refused")
	require.NoDirExists(t, filepath.Join(anchor, "basalt-engine"))
}

// Every other fact is init's to refuse, not to change.
func TestRepairBotHostRefusesAFactWithNoRepair(t *testing.T) {
	t.Parallel()
	dir := realTempDir(t)
	err := credfiles.RepairBotHost(bothostspec.FactError{Path: dir, Problem: "is owned by uid 5, not root"})
	require.ErrorContains(t, err, "basalt init does not change that itself")
}
