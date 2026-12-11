// Package bothost recognizes a bot computer (contract/setup.md,
// the bot computer section) from facts on the computer itself, never from
// the environment, the host name or the hardware. It has one adapter,
// Muse. Every process asks once at its own start (bothostspec.BotHosts).
package bothost

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/bothostspec"
	"github.com/basaltdbhq/basaltdb/internal/platform/osservice"
)

const goosLinux = "linux"

// The Muse markers: the image's os-release IMAGE_ID, the host runtime's
// state folder, and the unit that runs the bot's commands. All must hold.
const (
	museName       = "Muse"
	museImageID    = "hatch-image"
	etcOSRelease   = "/etc/os-release"
	usrOSRelease   = "/usr/lib/os-release"
	imageIDKey     = "IMAGE_ID"
	museRuntimeDir = "/run/hatch"
	museExecUnit   = "/etc/systemd/system/hatch-execd.service"
)

// The folders Muse states: the kept folder is the host's; the anchor and
// everything in it are BasaltDB's.
const (
	museKeptFolder = "/home/hatch"
	anchorName     = "basalt"
	binDirName     = "bin"
	binaryName     = "basalt"
	engineDirName  = "basalt-engine"
)

// groupOtherWrite are the mode bits that let someone besides the owner
// change a file or a folder's entries.
const groupOtherWrite = 0o022

// engineDirMode is the engine folder's mode, setgid aside.
const engineDirMode = 0o700

// Muse recognizes the Muse bot computer from Facts.
type Muse struct{ Facts Facts }

// New is the Muse adapter over this computer's own facts.
func New() Muse { return Muse{Facts: osFacts{}} }

// Recognize is Check without its reason (bothostspec.BotHosts).
func (m Muse) Recognize() (bothostspec.Host, bool) {
	h, err := m.Check()
	return h, err == nil
}

// Check is the recognized Muse host, or why it is not one: an error
// wrapping bothostspec.ErrNotRecognized when a marker does not hold, or a
// *bothostspec.FactError when every marker holds and a folder it states
// does not.
func (m Muse) Check() (bothostspec.Host, error) {
	if err := m.markers(); err != nil {
		return bothostspec.Host{}, err
	}
	host := museHost()
	if err := m.folderFacts(host); err != nil {
		return bothostspec.Host{}, err
	}
	return host, nil
}

func museHost() bothostspec.Host {
	anchor := filepath.Join(museKeptFolder, anchorName)
	return bothostspec.Host{
		Name:       museName,
		KeptFolder: museKeptFolder,
		Anchor:     anchor,
		EngineDir:  filepath.Join(anchor, engineDirName),
		Binary:     filepath.Join(anchor, binDirName, binaryName),
	}
}

// notRecognized is a marker that does not hold.
func notRecognized(format string, args ...any) error {
	return fmt.Errorf("%w: %s", bothostspec.ErrNotRecognized, fmt.Sprintf(format, args...))
}

// markers checks the Muse markers, each read without following a link:
// Linux and root, the image id, the runtime folder, the command unit, and
// no BasaltDB engine service set up. Absent means the path does not exist;
// any other error reading a marker is a marker that does not hold.
func (m Muse) markers() error {
	if m.Facts.GOOS() != goosLinux {
		return notRecognized("not Linux")
	}
	if m.Facts.Euid() != 0 {
		return notRecognized("not root")
	}
	if id, ok := m.imageID(); !ok || id != museImageID {
		return notRecognized("the os-release IMAGE_ID is not the image's")
	}
	if st, err := m.Facts.Lstat(museRuntimeDir); err != nil || !st.Mode.IsDir() {
		return notRecognized("%s is not a real folder", museRuntimeDir)
	}
	if _, err := m.Facts.Lstat(museExecUnit); err != nil {
		return notRecognized("%s does not exist", museExecUnit)
	}
	for _, p := range []string{config.DefaultPath(goosLinux), osservice.SystemdUnitPath} {
		if _, err := m.Facts.Lstat(p); !errors.Is(err, fs.ErrNotExist) {
			return notRecognized("an engine service is set up (%s)", p)
		}
	}
	return nil
}

// imageID is os-release's IMAGE_ID: from /etc/os-release, or from
// /usr/lib/os-release when /etc/os-release does not exist or is a link
// (the usual /etc/os-release is a link to it). A link is never followed:
// a link at /usr/lib/os-release, or any other error reading either file,
// is no value.
func (m Muse) imageID() (string, bool) {
	data, err := m.Facts.ReadFile(etcOSRelease)
	if errors.Is(err, fs.ErrNotExist) || errors.Is(err, ErrLink) {
		data, err = m.Facts.ReadFile(usrOSRelease)
	}
	if err != nil {
		return "", false
	}
	return osReleaseValue(data, imageIDKey)
}

// folderFacts checks the folders the host states: the anchor and bin/ real
// folders, root's, writable by no group and no other; the binary a regular
// file like them and the running binary; the engine folder a real folder,
// root's, mode 0700 (setgid ignored).
func (m Muse) folderFacts(host bothostspec.Host) error {
	binDir := filepath.Dir(host.Binary)
	for _, dir := range []string{host.Anchor, binDir} {
		if err := m.rootFolder(host, dir); err != nil {
			return err
		}
	}
	if err := m.binary(host); err != nil {
		return err
	}
	return m.engineDir(host)
}

func factError(host bothostspec.Host, path, problem, fix string) *bothostspec.FactError {
	return &bothostspec.FactError{Host: host.Name, Path: path, Problem: problem, Fix: fix}
}

func installFix(host bothostspec.Host) string {
	return "install basalt as " + host.Binary
}

// owned checks what every path the host states shares: it exists, it is
// not a link, and root owns it.
func (m Muse) owned(host bothostspec.Host, path, fix string) (Stat, error) {
	st, err := m.Facts.Lstat(path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		fe := factError(host, path, "does not exist", fix)
		fe.Missing = true
		return st, fe
	case err != nil:
		return st, factError(host, path, "cannot be read ("+err.Error()+")", fix)
	case st.Mode&fs.ModeSymlink != 0:
		return st, factError(host, path, "is a link, which is refused", "replace it with a real one: "+fix)
	case st.UID != 0:
		return st, factError(host, path, fmt.Sprintf("is owned by uid %d, not root", st.UID), "chown root "+path)
	}
	return st, nil
}

func (m Muse) rootFolder(host bothostspec.Host, dir string) error {
	st, err := m.owned(host, dir, installFix(host))
	if err != nil {
		return err
	}
	if !st.Mode.IsDir() {
		return factError(host, dir, "is not a folder", installFix(host))
	}
	return notWritable(host, dir, st)
}

// notWritable checks a real folder or file root owns (owned checked it):
// one group or others may write is init's to repair.
func notWritable(host bothostspec.Host, path string, st Stat) error {
	if perm := st.Mode.Perm(); perm&groupOtherWrite != 0 {
		fe := factError(host, path, fmt.Sprintf("is writable by group or others (mode %04o)", perm), "chmod go-w "+path)
		fe.Repair = bothostspec.RepairGroupOtherWrite
		return fe
	}
	return nil
}

func (m Muse) binary(host bothostspec.Host) error {
	st, err := m.owned(host, host.Binary, installFix(host))
	if err != nil {
		return err
	}
	if !st.Mode.IsRegular() {
		return factError(host, host.Binary, "is not a regular file", installFix(host))
	}
	if err := notWritable(host, host.Binary, st); err != nil {
		return err
	}
	exe, err := m.Facts.Executable()
	if err != nil || exe.Dev != st.Dev || exe.Ino != st.Ino {
		return factError(host, host.Binary, "is not the running binary", "run basalt as "+host.Binary)
	}
	return nil
}

func (m Muse) engineDir(host bothostspec.Host) error {
	fix := "run basalt init --remote as root"
	st, err := m.owned(host, host.EngineDir, fix)
	if fe := (*bothostspec.FactError)(nil); errors.As(err, &fe) && fe.Missing {
		fe.Repair = bothostspec.RepairMakeEngineDir
	}
	if err != nil {
		return err
	}
	if !st.Mode.IsDir() {
		return factError(host, host.EngineDir, "is not a folder", fix)
	}
	if st.Mode.Perm() != engineDirMode || st.Mode&(fs.ModeSetuid|fs.ModeSticky) != 0 {
		return factError(host, host.EngineDir, fmt.Sprintf("has mode %04o, not %04o", st.Mode.Perm(), engineDirMode),
			fmt.Sprintf("chmod %04o %s", engineDirMode, host.EngineDir))
	}
	return nil
}
