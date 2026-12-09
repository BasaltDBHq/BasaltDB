// Package botuser makes and becomes the OS user a bot that runs as root
// sets up as on a computer with no service manager (CONTRACT.md, Setup, A
// bot that runs as root). Everything the engine keeps lives in the engine
// folder beside the bot's own basalt binary, <dir of binary>/../basalt-engine,
// which is the user's home: root recreates the user from the folder's owner
// when it is gone, gives up root for good and runs the same binary again as
// that user.
package botuser

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/basaltdbhq/basaltdb/internal/config"
)

// EngineDirName is the engine folder's name, beside the binary's folder.
const EngineDirName = "basalt-engine"

// EngineDir is the engine folder of the basalt binary at exe (its symlinks
// resolved): <dir of exe>/../basalt-engine.
func EngineDir(exe string) string {
	return filepath.Join(filepath.Dir(filepath.Dir(exe)), EngineDirName)
}

// ErrNotSetUp: the engine folder beside the binary is missing, so basalt
// mcp and init --remove have nothing to run as.
var ErrNotSetUp = errors.New("this computer has no service manager, so a root bot's engine runs as its own OS user from the folder basalt-engine beside basalt's bin folder, and that folder is missing: run basalt init --remote as root first")

// ErrUIDTaken: the engine folder's uid or gid is another user's or
// group's.
var ErrUIDTaken = errors.New("the engine folder's owner is taken")

// ErrBinaryWritable: the engine's OS user could change the binary root
// runs.
var ErrBinaryWritable = errors.New("the engine's OS user could change the basalt binary that root runs: install basalt in a folder only root can change, then run the command again")

// changeable reports whether the user a can change a file or folder with
// owner uid, group gid and permission bits perm: it owns it, or its group
// or others may write it. A folder with the sticky bit (as /tmp) is not
// changeable through group or other write: the user cannot rename or
// remove entries it does not own there.
func changeable(a Account, uid, gid int, perm uint32, dir bool) bool {
	const (
		groupWrite = 0o020
		otherWrite = 0o002
		sticky     = 0o1000
	)
	if uid == a.UID {
		return true
	}
	if dir && perm&sticky != 0 {
		return false
	}
	return perm&otherWrite != 0 || (gid == a.GID && perm&groupWrite != 0)
}

// Account is the bot user's identity and home, the engine folder.
type Account struct {
	Name     string
	UID, GID int
	Home     string
}

// ConfigHome is the user's config directory (XDG_CONFIG_HOME).
func (a Account) ConfigHome() string { return filepath.Join(a.Home, ".config") }

// ConfigPath is the user's engine.json, where a same-user init writes it.
func (a Account) ConfigPath() string { return config.UserPath(a.ConfigHome()) }

// Env is environ for a process of the user: its HOME, USER, LOGNAME and XDG
// directories, and none of root's sudo or XDG variables (XDG_RUNTIME_DIR is
// root's).
func Env(a Account, environ []string) []string {
	out := make([]string, 0, len(environ)+7)
	for _, kv := range environ {
		k, _, _ := strings.Cut(kv, "=")
		if strings.HasPrefix(k, "SUDO_") || strings.HasPrefix(k, "XDG_") || slices.Contains([]string{"HOME", "USER", "LOGNAME", "MAIL"}, k) {
			continue
		}
		out = append(out, kv)
	}
	return append(out,
		"HOME="+a.Home,
		"USER="+a.Name,
		"LOGNAME="+a.Name,
		"XDG_CONFIG_HOME="+a.ConfigHome(),
		"XDG_DATA_HOME="+filepath.Join(a.Home, ".local", "share"),
		"XDG_STATE_HOME="+filepath.Join(a.Home, ".local", "state"),
		"XDG_CACHE_HOME="+filepath.Join(a.Home, ".cache"),
	)
}

// IDs are the process's identity calls; kernelIDs is the real one.
type IDs interface {
	Setgroups(gids []int) error
	Setgid(gid int) error
	Setuid(uid int) error
	Getresuid() (ruid, euid, suid int)
	Getresgid() (rgid, egid, sgid int)
	Getgroups() ([]int, error)
}

// ErrStillRoot is Drop's error when the process could become root again.
var ErrStillRoot = errors.New("the process could still become root")

// Drop gives up root for good: the supplementary groups, then the group,
// then the user, in that order (after setuid the process could no longer
// change its groups), and then checks that the real, effective and saved
// ids are all the user's and that it cannot set uid 0 again. Any error
// leaves the process to exit: the caller never goes on as root.
func Drop(ids IDs, a Account) error {
	if a.UID <= 0 || a.GID <= 0 {
		return fmt.Errorf("OS user %s has uid %d and gid %d: basalt drops root only to a user and group that are not root's", a.Name, a.UID, a.GID)
	}
	if err := ids.Setgroups([]int{a.GID}); err != nil {
		return fmt.Errorf("drop to OS user %s: setgroups: %w", a.Name, err)
	}
	if err := ids.Setgid(a.GID); err != nil {
		return fmt.Errorf("drop to OS user %s: setgid: %w", a.Name, err)
	}
	if err := ids.Setuid(a.UID); err != nil {
		return fmt.Errorf("drop to OS user %s: setuid: %w", a.Name, err)
	}
	if r, e, s := ids.Getresuid(); r != a.UID || e != a.UID || s != a.UID {
		return fmt.Errorf("drop to OS user %s: uids are %d/%d/%d, not %d: %w", a.Name, r, e, s, a.UID, ErrStillRoot)
	}
	if r, e, s := ids.Getresgid(); r != a.GID || e != a.GID || s != a.GID {
		return fmt.Errorf("drop to OS user %s: gids are %d/%d/%d, not %d: %w", a.Name, r, e, s, a.GID, ErrStillRoot)
	}
	groups, err := ids.Getgroups()
	if err != nil {
		return fmt.Errorf("drop to OS user %s: getgroups: %w", a.Name, err)
	}
	if slices.ContainsFunc(groups, func(g int) bool { return g != a.GID }) {
		return fmt.Errorf("drop to OS user %s: groups %v remain: %w", a.Name, groups, ErrStillRoot)
	}
	if ids.Setuid(0) == nil {
		return fmt.Errorf("drop to OS user %s: setuid(0) worked: %w", a.Name, ErrStillRoot)
	}
	return nil
}
