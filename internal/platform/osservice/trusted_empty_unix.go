//go:build unix

package osservice

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"golang.org/x/sys/unix"
)

// rootOnlyDirMode is the mode of a folder only root reaches: an engine
// folder on a recognized bot computer.
const rootOnlyDirMode = 0o700

// accessBits are a mode's read, write and search bits, without setuid,
// setgid and sticky.
const accessBits = 0o777

// opRemove and opStat are the Op of an os.PathError for a failed remove or
// stat.
const (
	opRemove = "remove"
	opStat   = "stat"
)

// maxEmptyDepth bounds how deep EmptyRootDir goes, one descriptor per
// level: the engine's folder is a few levels deep.
const maxEmptyDepth = 32

// EmptyRootDir deletes everything in the folder name in the directory,
// and keeps the folder itself (contract/connect.md, The removal hand-off,
// on a recognized bot computer). The folder is opened relative to the
// directory's descriptor without following a link, and must be a real
// folder owned by root with mode 0700 (a setgid bit is ignored); anything
// else is refused and nothing is deleted. Everything below it is reached
// relative to the descriptor of the folder above it, never by path: a link
// is unlinked, never followed, and a folder is emptied, then removed. Every
// failure is returned after the rest ran.
func (d *TrustedDir) EmptyRootDir(name string) error {
	if err := d.name(name); err != nil {
		return err
	}
	full := filepath.Join(d.path, name)
	fd, err := openDirAt(d.fd, name, full)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := fstat(fd, &st); err != nil {
		return &os.PathError{Op: opStat, Path: full, Err: err}
	}
	switch perm := statMode(st.Mode) & accessBits; {
	case !dirPolicy.rootUID(st.Uid):
		return fmt.Errorf("%s is owned by uid %d, not root, so it stays", full, st.Uid)
	case perm != rootOnlyDirMode:
		return fmt.Errorf("%s has mode %04o, not %04o, so it stays", full, perm, rootOnlyDirMode)
	}
	return emptyAt(fd, full, 0)
}

// emptyAt deletes every entry in the folder open at fd (path is its name in
// errors).
func emptyAt(fd int, path string, depth int) error {
	if depth >= maxEmptyDepth {
		return fmt.Errorf("%s is more than %d folders deep, so it stays", path, maxEmptyDepth)
	}
	names, err := namesAt(fd, path)
	if err != nil {
		return err
	}
	var errs []error
	for _, n := range names {
		errs = append(errs, removeTreeAt(fd, n, filepath.Join(path, n), depth))
	}
	return errors.Join(errs...)
}

// removeTreeAt deletes the entry name in the folder open at pfd: a folder is
// opened without following a link, emptied and removed; anything else (a
// link included) is unlinked.
func removeTreeAt(pfd int, name, full string, depth int) error {
	var st unix.Stat_t
	if err := unix.Fstatat(pfd, name, &st, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		if errors.Is(err, unix.ENOENT) {
			return nil
		}
		return &os.PathError{Op: opStat, Path: full, Err: err}
	}
	if statMode(st.Mode)&unix.S_IFMT != unix.S_IFDIR {
		if err := unix.Unlinkat(pfd, name, 0); err != nil && !errors.Is(err, unix.ENOENT) {
			return &os.PathError{Op: opRemove, Path: full, Err: err}
		}
		return nil
	}
	fd, err := openDirAt(pfd, name, full)
	if err != nil {
		return err
	}
	err = emptyAt(fd, full, depth+1)
	unix.Close(fd)
	if err != nil {
		return err
	}
	if err := unix.Unlinkat(pfd, name, unix.AT_REMOVEDIR); err != nil && !errors.Is(err, unix.ENOENT) {
		return &os.PathError{Op: opRemove, Path: full, Err: err}
	}
	return nil
}

// namesAt are the entries of the folder open at fd, read through a new
// descriptor for it.
func namesAt(fd int, path string) ([]string, error) {
	dfd, err := unix.Openat(fd, ".", dirFlags, 0)
	if err != nil {
		return nil, &os.PathError{Op: opOpen, Path: path, Err: err}
	}
	f := os.NewFile(uintptr(dfd), path)
	defer f.Close()
	return f.Readdirnames(-1)
}
