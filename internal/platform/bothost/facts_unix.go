//go:build unix

package bothost

import (
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"syscall"

	"golang.org/x/sys/unix"
)

// maxOSRelease bounds an os-release read.
const maxOSRelease = 64 << 10

// procSelfExe names the running binary on Linux.
const procSelfExe = "/proc/self/exe"

// osFacts are this computer's facts.
type osFacts struct{}

func (osFacts) GOOS() string { return runtime.GOOS }

func (osFacts) Euid() int { return os.Geteuid() }

func (osFacts) Lstat(path string) (Stat, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return Stat{}, err
	}
	return statOf(fi)
}

func (osFacts) ReadFile(path string) ([]byte, error) {
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if errors.Is(err, unix.ELOOP) {
		return nil, fmt.Errorf("%s %w", path, ErrLink)
	}
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	return io.ReadAll(io.LimitReader(f, maxOSRelease))
}

func (osFacts) Executable() (Stat, error) {
	fi, err := os.Stat(procSelfExe)
	if err != nil {
		return Stat{}, err
	}
	return statOf(fi)
}

func statOf(fi os.FileInfo) (Stat, error) {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return Stat{}, errors.New("no owner in the file's facts")
	}
	return Stat{UID: st.Uid, Mode: fi.Mode(), Dev: toU64(st.Dev), Ino: toU64(st.Ino)}, nil
}

// toU64 converts a stat field to uint64: Dev is int32 on darwin and uint64
// on linux, so a generic conversion is needed on the first and not flagged
// as unnecessary on the second.
func toU64[T ~int32 | ~uint32 | ~uint64](v T) uint64 { return uint64(v) }
