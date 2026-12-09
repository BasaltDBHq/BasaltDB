package credfiles

import (
	"errors"
	"io/fs"
	"os"
)

// MissingPaths is those of paths that do not exist, not following a link:
// what a root init --remote is about to create.
func MissingPaths(paths []string) []string {
	var missing []string
	for _, p := range paths {
		if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
			missing = append(missing, p)
		}
	}
	return missing
}

// RemoveMade removes each path, a file or an empty directory, and ignores a
// failure: a root run that failed undoes what it made.
func RemoveMade(paths []string) {
	for _, p := range paths {
		_ = os.Remove(p)
	}
}
