//go:build linux

package botuser

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"

	"golang.org/x/sys/unix"
)

// nologin is the bot user's shell: no one logs in as it.
const nologin = "/usr/sbin/nologin"

const (
	// engineDirMode is the engine folder's mode: the user's alone.
	engineDirMode = 0o700
	// permBits are a mode's permission bits, setuid, setgid and sticky
	// included; searchOther is the search bit for others (o+x).
	permBits    = 0o7777
	searchOther = 0o001
)

// Lookup finds the OS user name; false when there is none.
func Lookup(name string) (Account, bool, error) {
	u, err := user.Lookup(name)
	var unknown user.UnknownUserError
	if errors.As(err, &unknown) {
		return Account{}, false, nil
	}
	if err != nil {
		return Account{}, false, err
	}
	uid, err := strconv.Atoi(u.Uid)
	if err != nil {
		return Account{}, false, err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return Account{}, false, err
	}
	return Account{Name: u.Username, UID: uid, GID: gid, Home: u.HomeDir}, true, nil
}

// HasConfig reports whether the engine folder of the binary at exe holds
// an engine.json: a regular file owned by the folder's owner, in a real
// folder (not a symlink) that root does not own. Root only looks at the
// entries, never reads the file: the command reads it after the drop.
func HasConfig(name, exe string) bool {
	dir := EngineDir(exe)
	st, err := lstat(dir)
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Uid == 0 {
		return false
	}
	a := Account{Name: name, UID: int(st.Uid), GID: int(st.Gid), Home: dir}
	cf, err := lstat(a.ConfigPath())
	return err == nil && cf.Mode&unix.S_IFMT == unix.S_IFREG && cf.Uid == st.Uid
}

// Prepare is root's part before the drop (CONTRACT.md, Setup, A bot that
// runs as root), for the basalt binary at exe (its symlinks resolved):
//   - the engine folder, <dir of exe>/../basalt-engine, is the user's home.
//     When it is missing, create makes it (mode 0700, owned by the user,
//     which useradd makes when it is missing); without create that is
//     ErrNotSetUp.
//   - the user is the one whose uid owns the folder. When /etc/passwd no
//     longer has it (a replaced computer keeps the folder but not the
//     user), it is made again with that uid and the folder's gid; a uid or
//     gid that belongs to another user or group is refused.
//   - each folder above the engine folder gets the search bit for others
//     (o+x) when it lacks it, and nothing else, so the user can reach its
//     home.
//   - the binary and its folder must be reachable by the user and not
//     changeable by it: root runs that binary.
//
// What it changes is said on w.
func Prepare(ctx context.Context, name, exe string, create bool, w io.Writer) (Account, error) {
	dir := EngineDir(exe)
	if _, err := lstat(dir); errors.Is(err, fs.ErrNotExist) {
		if !create {
			return Account{}, fmt.Errorf("%w: %s is missing", ErrNotSetUp, dir)
		}
		if err := makeEngineDir(ctx, name, dir, w); err != nil {
			return Account{}, err
		}
	} else if err != nil {
		return Account{}, err
	}
	a, err := owner(name, dir)
	if err != nil {
		return Account{}, err
	}
	if err := ensureUser(ctx, a, w); err != nil {
		return Account{}, err
	}
	if err := reach(dir, w); err != nil {
		return Account{}, err
	}
	return a, checkBinary(a, exe)
}

// makeEngineDir makes dir for the user name: the user first (useradd, its
// own group, no home made for it, no login shell) when it is missing, then
// the folder, owned by the user and its own group, mode 0700. The explicit
// chown and chmod matter: a setgid parent would hand the folder its group
// and the setgid bit.
func makeEngineDir(ctx context.Context, name, dir string, w io.Writer) error {
	a, ok, err := Lookup(name)
	if err != nil {
		return err
	}
	if !ok {
		if err := useradd(ctx, name, dir, "--user-group"); err != nil {
			return err
		}
		if a, ok, err = Lookup(name); err != nil {
			return fmt.Errorf("make the OS user %s: %w", name, err)
		} else if !ok {
			return fmt.Errorf("make the OS user %s: useradd ran but the user is not there", name)
		}
		fmt.Fprintf(w, "basalt: made OS user %s (uid %d)\n", name, a.UID)
	}
	if a.UID <= 0 || a.GID <= 0 {
		return fmt.Errorf("OS user %s has uid %d and gid %d: basalt sets up a bot that runs as root only as a user and group that are not root's", name, a.UID, a.GID)
	}
	if err := os.Mkdir(dir, engineDirMode); err != nil {
		if errors.Is(err, fs.ErrExist) {
			return nil // another root start made it: owner() checks it
		}
		return err
	}
	if err := os.Lchown(dir, a.UID, a.GID); err != nil {
		return err
	}
	return os.Chmod(dir, engineDirMode)
}

// owner is the account the engine folder dir belongs to: a real folder,
// not a symlink, whose owner and group are not root, whose uid is no other
// user's, and, when the user exists, whose uid and gid are the user's.
func owner(name, dir string) (Account, error) {
	st, err := lstat(dir)
	if err != nil {
		return Account{}, err
	}
	if st.Mode&unix.S_IFMT != unix.S_IFDIR {
		return Account{}, fmt.Errorf("%s is not a folder: basalt keeps a root bot's engine in a folder of that name. Move it away and run basalt init --remote again", dir)
	}
	a := Account{Name: name, UID: int(st.Uid), GID: int(st.Gid), Home: dir}
	if a.UID == 0 || a.GID == 0 {
		return Account{}, fmt.Errorf("%s belongs to root (uid %d, gid %d), not to the OS user %s that basalt runs a root bot's engine as. Move it away and run basalt init --remote again", dir, a.UID, a.GID, name)
	}
	u, err := user.LookupId(strconv.Itoa(a.UID))
	if err == nil && u.Username != name {
		return Account{}, fmt.Errorf("%w: %s belongs to uid %d, which is the OS user %s on this computer, not %s. "+
			"Basalt does not run the engine as another user: move the folder away and run basalt init --remote again", ErrUIDTaken, dir, a.UID, u.Username, name)
	}
	if n, ok, err := Lookup(name); err != nil {
		return Account{}, err
	} else if ok && n.UID != a.UID {
		return Account{}, fmt.Errorf("%w: %s belongs to uid %d, but the OS user %s has uid %d. "+
			"If nothing else uses that user, remove it (userdel %s) and run the command again", ErrUIDTaken, dir, a.UID, name, n.UID, name)
	} else if ok && n.GID != a.GID {
		return Account{}, fmt.Errorf("%w: %s has group %d, but the OS user %s's group is %d: the engine would run in another group. "+
			"Give the folder the user's group (chgrp %d %s) and run the command again", ErrUIDTaken, dir, a.GID, name, n.GID, n.GID, dir)
	}
	return a, nil
}

// ensureUser makes the OS user a again when it is gone, with the folder's
// uid and gid: a computer that was replaced keeps the folder, whose files
// keep their numeric owner, but not /etc/passwd. The group is made again
// too when it is gone; a gid that is another group's is refused.
func ensureUser(ctx context.Context, a Account, w io.Writer) error {
	if _, ok, err := Lookup(a.Name); err != nil || ok {
		return err // owner() checked the uid
	}
	gid := strconv.Itoa(a.GID)
	g, err := user.LookupGroupId(gid)
	switch {
	case err == nil && g.Name != a.Name:
		return fmt.Errorf("%w: %s has group %d, which is the group %s on this computer, not %s. "+
			"Basalt does not run the engine in another group: move the folder away and run basalt init --remote again", ErrUIDTaken, a.Home, a.GID, g.Name, a.Name)
	case err != nil:
		if out, err := exec.CommandContext(ctx, "groupadd", "--system", "--gid", gid, a.Name).CombinedOutput(); err != nil {
			// Two root starts at once: the other one made it.
			if g, gerr := user.LookupGroupId(gid); gerr != nil || g.Name != a.Name {
				return toolErr("groupadd", a, err, out)
			}
		}
	}
	if err := useradd(ctx, a.Name, a.Home, "--uid", strconv.Itoa(a.UID), "--gid", gid); err != nil {
		// Two root starts at once: the other one made it.
		if n, ok, lerr := Lookup(a.Name); lerr == nil && ok && n.UID == a.UID {
			return nil
		}
		return err
	}
	fmt.Fprintf(w, "basalt: made OS user %s again (uid %d), the owner of %s\n", a.Name, a.UID, a.Home)
	return nil
}

func useradd(ctx context.Context, name, home string, extra ...string) error {
	args := append([]string{"--system", "--no-create-home", "--home-dir", home, "--shell", nologin}, extra...)
	out, err := exec.CommandContext(ctx, "useradd", append(args, name)...).CombinedOutput()
	if err != nil {
		return toolErr("useradd", Account{Name: name, Home: home}, err, out)
	}
	return nil
}

func toolErr(tool string, a Account, err error, out []byte) error {
	if errors.Is(err, exec.ErrNotFound) {
		return fmt.Errorf("this computer has no %s: make the OS user %s, with %s as its home, yourself, then run the command again", tool, a.Name, a.Home)
	}
	return fmt.Errorf("make the OS user %s: %s: %w: %s", a.Name, tool, err, strings.TrimSpace(string(out)))
}

// reach adds the search bit for others (o+x), and only that bit, to each
// folder above dir that lacks it, keeping its other bits (setgid and
// sticky included). A symlink on the way is refused: root changes no mode
// through one.
func reach(dir string, w io.Writer) error {
	for p := filepath.Dir(dir); ; p = filepath.Dir(p) {
		st, err := lstat(p)
		if err != nil {
			return err
		}
		if st.Mode&unix.S_IFMT != unix.S_IFDIR {
			return fmt.Errorf("%s is not a folder: basalt reaches its engine folder %s only through real folders", p, dir)
		}
		if mode := st.Mode & permBits; mode&searchOther == 0 {
			if err := unix.Chmod(p, mode|searchOther); err != nil {
				return fmt.Errorf("let the OS user reach %s: chmod o+x %s: %w", dir, p, err)
			}
			fmt.Fprintf(w, "basalt: added the search bit for others (o+x) to %s, so the engine's OS user can reach %s\n", p, dir)
		}
		if p == filepath.Dir(p) {
			return nil
		}
	}
}

// checkBinary: the user can run the binary at exe (others may search its
// folder and run it) and cannot change it: neither the file nor any folder
// from its folder up to / may be changeable by the user (changeable), or
// it could rename a folder on the way and plant another binary at the path
// root runs. Root runs that binary; basalt does not change its modes.
func checkBinary(a Account, exe string) error {
	for p, i := exe, 0; ; p, i = filepath.Dir(p), i+1 {
		st, err := lstat(p)
		if err != nil {
			return err
		}
		if i < 2 && st.Mode&searchOther == 0 {
			return fmt.Errorf("the OS user %s cannot run %s: %s lacks the execute bit for others. Make it (chmod o+x %s) and run the command again", a.Name, exe, p, p)
		}
		if changeable(a, int(st.Uid), int(st.Gid), st.Mode&permBits, st.Mode&unix.S_IFMT == unix.S_IFDIR) {
			return fmt.Errorf("%w: %s", ErrBinaryWritable, p)
		}
		if p == filepath.Dir(p) {
			return nil
		}
	}
}

func lstat(p string) (unix.Stat_t, error) {
	var st unix.Stat_t
	err := unix.Lstat(p, &st)
	if err != nil {
		err = &fs.PathError{Op: "lstat", Path: p, Err: err}
	}
	return st, err
}

// Become drops root to a and runs basalt's args again from exe, the same
// root-owned binary, with a's environment, in a's home (the engine folder):
// the process is replaced, so nothing runs as root after it. It returns
// only on an error, and the caller then exits.
func Become(a Account, exe string, args []string) error {
	if err := Drop(kernelIDs{}, a); err != nil {
		return err
	}
	env := Env(a, os.Environ())
	if err := os.Chdir(a.Home); err != nil {
		return err
	}
	return syscall.Exec(exe, append([]string{exe}, args...), env)
}

type kernelIDs struct{}

func (kernelIDs) Setgroups(gids []int) error { return syscall.Setgroups(gids) }
func (kernelIDs) Setgid(gid int) error       { return syscall.Setgid(gid) }
func (kernelIDs) Setuid(uid int) error       { return syscall.Setuid(uid) }
func (kernelIDs) Getresuid() (r, e, s int)   { return unix.Getresuid() }
func (kernelIDs) Getresgid() (r, e, s int)   { return unix.Getresgid() }
func (kernelIDs) Getgroups() ([]int, error)  { return syscall.Getgroups() }
