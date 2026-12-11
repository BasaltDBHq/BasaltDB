//go:build unix

package credfiles

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"

	"github.com/basaltdbhq/basaltdb/internal/core/bothostspec"
)

// The repairs basalt init --remote makes itself on a recognized bot
// computer (contract/setup.md, the bot computer section): it removes group
// and other write from the anchor, bin/ and the binary, and makes the
// engine folder. Each works on a descriptor opened from / one folder at a
// time without following a link, never by path, and gives nothing away:
// root cannot give a file to another user in the host's kept folder.

// groupOtherWrite are the mode bits that let someone besides the owner
// change a file or a folder's entries.
const groupOtherWrite = 0o022

// The mode bits a fchmod sets (permission, setuid, setgid, sticky) and the
// permission bits alone.
const (
	modeAllBits  = 0o7777
	modePermBits = 0o777
)

// The operations an error names.
const (
	opOpen = "open"
	opStat = "stat"
)

// engineDirMode is the engine folder's mode; the explicit fchmod also
// clears a setgid bit the folder inherited from the host's kept folder.
const engineDirMode = 0o700

// RepairBotHost makes fe's repair (bothostspec.Repair): it removes group
// and other write from fe.Path, a real folder or regular file owned by this
// process's user, or makes fe.Path, the engine folder, owned by this
// process's user with mode 0700. Any other fact is refused.
func RepairBotHost(fe bothostspec.FactError) error {
	switch fe.Repair {
	case bothostspec.RepairGroupOtherWrite:
		return dropGroupOtherWrite(fe.Path)
	case bothostspec.RepairMakeEngineDir:
		return makeEngineDir(fe.Path)
	case bothostspec.RepairNone:
	}
	return fmt.Errorf("%s %s: basalt init does not change that itself", fe.Path, fe.Problem)
}

// dropGroupOtherWrite removes group and other write from path, keeping its
// other mode bits.
func dropGroupOtherWrite(path string) error {
	fd, err := openNoFollow(path, unix.O_RDONLY|unix.O_NONBLOCK)
	if err != nil {
		return err
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return &os.PathError{Op: opStat, Path: path, Err: err}
	}
	mode := modeBits(st.Mode)
	if typ := mode & unix.S_IFMT; typ != unix.S_IFDIR && typ != unix.S_IFREG {
		return fmt.Errorf("%s is not a folder or a regular file", path)
	}
	if err := ownedBySelf(path, st.Uid); err != nil {
		return err
	}
	perm := mode & modeAllBits
	if perm&groupOtherWrite == 0 {
		return nil
	}
	if err := unix.Fchmod(fd, perm&^groupOtherWrite); err != nil {
		return &os.PathError{Op: "chmod", Path: path, Err: err}
	}
	return nil
}

// makeEngineDir makes dir in its folder, opened without following a link,
// and sets its mode to 0700 through its descriptor. A dir that appears
// meanwhile is refused: init makes only a folder that did not exist.
func makeEngineDir(dir string) error {
	parent, name := filepath.Dir(dir), filepath.Base(dir)
	pfd, err := openNoFollow(parent, unix.O_RDONLY|unix.O_DIRECTORY)
	if err != nil {
		return err
	}
	defer unix.Close(pfd)
	var pst unix.Stat_t
	if err := unix.Fstat(pfd, &pst); err != nil {
		return &os.PathError{Op: opStat, Path: parent, Err: err}
	}
	if err := ownedBySelf(parent, pst.Uid); err != nil {
		return err
	}
	if perm := modeBits(pst.Mode) & modePermBits; perm&groupOtherWrite != 0 {
		return fmt.Errorf("%s is writable by group or others (mode %04o)", parent, perm)
	}
	if err := unix.Mkdirat(pfd, name, engineDirMode); err != nil {
		if errors.Is(err, unix.EEXIST) {
			return fmt.Errorf("%s appeared while basalt init ran; run it again", dir)
		}
		return &os.PathError{Op: "mkdir", Path: dir, Err: err}
	}
	fd, err := unix.Openat(pfd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
	if err != nil {
		return &os.PathError{Op: opOpen, Path: dir, Err: err}
	}
	defer unix.Close(fd)
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		return &os.PathError{Op: opStat, Path: dir, Err: err}
	}
	if err := ownedBySelf(dir, st.Uid); err != nil {
		return err
	}
	if err := unix.Fchmod(fd, engineDirMode); err != nil {
		return &os.PathError{Op: "chmod", Path: dir, Err: err}
	}
	return nil
}

// ownedBySelf refuses a path this process's user does not own.
func ownedBySelf(path string, uid uint32) error {
	if self := os.Geteuid(); int64(uid) != int64(self) {
		return fmt.Errorf("%s is owned by uid %d, not uid %d", path, uid, self)
	}
	return nil
}

// openNoFollow opens path from / one name at a time without following a
// link: every folder on the way as a folder, and path itself with flags.
func openNoFollow(path string, flags int) (int, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) == "/" {
		return -1, fmt.Errorf("%s is not an absolute path below /", path)
	}
	fd, err := unix.Open("/", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return -1, &os.PathError{Op: opOpen, Path: "/", Err: err}
	}
	cur := "/"
	names := strings.Split(strings.TrimPrefix(filepath.Clean(path), "/"), "/")
	for i, name := range names {
		cur = filepath.Join(cur, name)
		f := unix.O_RDONLY | unix.O_DIRECTORY
		if i == len(names)-1 {
			f = flags
		}
		next, err := unix.Openat(fd, name, f|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		link := errors.Is(err, unix.ELOOP) || (errors.Is(err, unix.ENOTDIR) && isLinkAt(fd, name))
		unix.Close(fd)
		switch {
		case link:
			return -1, fmt.Errorf("%s is a link, which is refused", cur)
		case err != nil:
			return -1, &os.PathError{Op: opOpen, Path: cur, Err: err}
		}
		fd = next
	}
	return fd, nil
}

// isLinkAt reports whether name in the folder dfd is a link.
func isLinkAt(dfd int, name string) bool {
	var st unix.Stat_t
	return unix.Fstatat(dfd, name, &st, unix.AT_SYMLINK_NOFOLLOW) == nil && modeBits(st.Mode)&unix.S_IFMT == unix.S_IFLNK
}

// modeBits is a unix.Stat_t's mode as uint32: the field is uint16 on darwin
// and uint32 on linux.
func modeBits[T ~uint16 | ~uint32](m T) uint32 { return uint32(m) }
