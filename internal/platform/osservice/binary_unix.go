//go:build unix

package osservice

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// CheckBinary refuses a binary at path that anyone but root could change
// (see the package CheckBinaryFrom, with no anchor), checking both the path the unit names and
// the file it resolves to.
func (OSSystem) CheckBinary(path string) error { return OSSystem{}.CheckBinaryFrom("", path) }

// CheckBinaryFrom is CheckBinary whose walks end at a recognized bot
// computer's anchor (the package CheckBinaryFrom), "" for none: the path
// and the file it resolves to each walk from the anchor only when they are
// below it.
func (OSSystem) CheckBinaryFrom(anchor, path string) error {
	if err := CheckBinaryFrom(anchor, path, lstatOwner); err != nil {
		return err
	}
	real, err := filepath.EvalSymlinks(path)
	if err != nil || real == filepath.Clean(path) {
		return err
	}
	return CheckBinaryFrom(anchor, real, lstatOwner)
}

func lstatOwner(path string) (FileStat, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return FileStat{}, err
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return FileStat{}, errors.New("no owner in the file's stat")
	}
	return FileStat{UID: st.Uid, Mode: fi.Mode()}, nil
}
