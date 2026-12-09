//go:build linux

package botuser

import (
	"context"
	"errors"
	"fmt"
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

// homeParent is where a new bot user's home goes: bot computers keep /home
// across a restart.
const homeParent = "/home"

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

// Ensure is the OS user name, made with useradd (its own group, its home
// in /home, no login shell) when it is missing, and its home checked.
func Ensure(ctx context.Context, name string) (Account, error) {
	a, ok, err := Lookup(name)
	if err != nil {
		return Account{}, err
	}
	if !ok {
		home := filepath.Join(homeParent, name)
		out, err := exec.CommandContext(ctx, "useradd", "--system", "--user-group", "--create-home",
			"--home-dir", home, "--shell", "/usr/sbin/nologin", name).CombinedOutput()
		if errors.Is(err, exec.ErrNotFound) {
			return Account{}, fmt.Errorf("this computer has no useradd: make the OS user %s with its home in %s yourself, then run basalt init --remote again", name, home)
		}
		if err != nil {
			return Account{}, fmt.Errorf("make the OS user %s: useradd: %w: %s", name, err, strings.TrimSpace(string(out)))
		}
		if a, ok, err = Lookup(name); err != nil {
			return Account{}, fmt.Errorf("make the OS user %s: %w", name, err)
		}
		if !ok {
			return Account{}, fmt.Errorf("make the OS user %s: useradd ran but the user is not there", name)
		}
	}
	return a, checkHome(a)
}

// checkHome: the home is an absolute path to a real folder the user owns.
// A service engine's user (basalt service install makes it with home
// /nonexistent) has none.
func checkHome(a Account) error {
	fi, err := os.Lstat(a.Home)
	if err == nil && filepath.IsAbs(a.Home) && fi.IsDir() && ownedBy(fi, a.UID) {
		return nil
	}
	return fmt.Errorf("the OS user %s exists, but its home %q is not a folder it owns, where basalt sets up a bot that runs as root. "+
		"If nothing else uses that user, remove it (userdel %s) and run basalt init --remote again", a.Name, a.Home, a.Name)
}

func ownedBy(fi fs.FileInfo, uid int) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && int(st.Uid) == uid
}

// HasConfig reports whether the user's engine.json is there: a regular
// file the user owns, in a home that passes checkHome. Root only looks at
// it, never reads it: the command reads it after the drop.
func HasConfig(a Account) bool {
	if checkHome(a) != nil {
		return false
	}
	fi, err := os.Lstat(a.ConfigPath())
	return err == nil && fi.Mode().IsRegular() && ownedBy(fi, a.UID)
}

// Become drops root to a and runs basalt's args again from a.Binary(), with
// a's environment, in a's home: the process is replaced, so nothing runs
// as root after it. With withCopy, the running binary is first opened as root
// and, after the drop, written to a.Binary() (unless it runs from there).
// It returns only on an error, and the caller then exits.
func Become(a Account, args []string, withCopy bool) error {
	var src *os.File
	if withCopy {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if !samePath(exe, a.Binary()) {
			if src, err = os.Open(exe); err != nil {
				return err
			}
			defer src.Close()
		}
	}
	if err := Drop(kernelIDs{}, a); err != nil {
		return err
	}
	env := Env(a, os.Environ())
	if err := os.Chdir(a.Home); err != nil {
		return err
	}
	if src != nil {
		if err := copyBinary(src, a.Binary()); err != nil {
			return fmt.Errorf("copy basalt to %s: %w", a.Binary(), err)
		}
	} else if _, err := os.Stat(a.Binary()); err != nil {
		return fmt.Errorf("%s is missing: run basalt init --remote again as root, which copies it there (%w)", a.Binary(), err)
	}
	return syscall.Exec(a.Binary(), append([]string{a.Binary()}, args...), env)
}

func samePath(a, b string) bool {
	ra, err := filepath.EvalSymlinks(a)
	if err != nil {
		return false
	}
	rb, err := filepath.EvalSymlinks(b)
	return err == nil && ra == rb
}

type kernelIDs struct{}

func (kernelIDs) Setgroups(gids []int) error { return syscall.Setgroups(gids) }
func (kernelIDs) Setgid(gid int) error       { return syscall.Setgid(gid) }
func (kernelIDs) Setuid(uid int) error       { return syscall.Setuid(uid) }
func (kernelIDs) Getresuid() (r, e, s int)   { return unix.Getresuid() }
func (kernelIDs) Getresgid() (r, e, s int)   { return unix.Getresgid() }
func (kernelIDs) Getgroups() ([]int, error)  { return syscall.Getgroups() }
