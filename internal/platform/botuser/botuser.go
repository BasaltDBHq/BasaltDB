// Package botuser makes and becomes the OS user a bot that runs as root
// sets up as on a computer with no service manager (CONTRACT.md, Setup, A
// bot that runs as root): root makes the user, copies the binary into its
// home, gives up root for good and runs the command again as that user.
package botuser

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/basaltdbhq/basaltdb/internal/config"
)

// Account is the bot user's identity and home.
type Account struct {
	Name     string
	UID, GID int
	Home     string
}

// Binary is the copy of basalt in the user's home, the path the agent's
// client registers.
func (a Account) Binary() string { return filepath.Join(a.Home, "bin", "basalt") }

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

// binaryMode is the copy's mode and its folder's.
const binaryMode = 0o755

// copyBinary writes src to dst (mode 0755) through a new file in dst's
// folder renamed into place, so a running copy is never changed under it.
// It runs after the drop: the user owns the folder and the copy.
func copyBinary(src io.Reader, dst string) error {
	dir := filepath.Dir(dst)
	if err := os.MkdirAll(dir, binaryMode); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".basalt-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, src); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(binaryMode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), dst)
}
