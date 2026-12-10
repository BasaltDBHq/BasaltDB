package bothost

import (
	"errors"
	"io/fs"
)

// ErrLink is a ReadFile of a path that is a link, which is never followed.
var ErrLink = errors.New("is a link, which is not followed")

// Stat is what the adapter needs to know about one path: its owner, its
// mode (type, permission and special bits) and its identity.
type Stat struct {
	UID      uint32
	Mode     fs.FileMode
	Dev, Ino uint64
}

// Facts are the computer's facts the adapter reads. Tests replace them
// with fake ones.
type Facts interface {
	// GOOS is the operating system.
	GOOS() string
	// Euid is the process's effective uid.
	Euid() int
	// Lstat stats path without following a link at it.
	Lstat(path string) (Stat, error)
	// ReadFile reads the regular file at path without following a link at
	// it: a link there is an error wrapping ErrLink.
	ReadFile(path string) ([]byte, error)
	// Executable stats the running binary (/proc/self/exe).
	Executable() (Stat, error)
}
