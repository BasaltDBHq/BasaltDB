package handofffiles

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/lib/strictjson"
)

// GrantFile is the engine's database relay grant in its state directory
// Dir (handoff.GrantFile): relay-grant.json, a 0600 file of the engine's
// user, written atomically. It names the person's database host: it is
// read with the credential file's rules and never logged.
type GrantFile struct{ Dir string }

// GrantFileName is the grant's file in the state directory.
const GrantFileName = "relay-grant.json"

// grantMaxBytes bounds the file: a grant is well under 2 KiB.
const grantMaxBytes = 8 << 10

// grantJSON is the file's content.
type grantJSON struct {
	Grant string `json:"grant"`
}

func (f GrantFile) path() string { return filepath.Join(f.Dir, GrantFileName) }

// Load is the stored grant, "" when there is no file.
func (f GrantFile) Load() (string, error) {
	raw, _, err := config.ReadOwnCredentialLimit(f.path(), grantMaxBytes)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", nil
	case err != nil:
		return "", err
	}
	var g grantJSON
	if err := strictjson.Decode([]byte(raw), &g); err != nil {
		return "", fmt.Errorf("%s is not a stored grant", f.path())
	}
	return g.Grant, nil
}

// Save replaces the file with token, making the state directory when it
// is missing.
func (f GrantFile) Save(token string) error {
	raw, err := json.Marshal(grantJSON{Grant: token})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(f.Dir, cacheDirMode); err != nil {
		return err
	}
	return config.WriteFile(f.path(), append(raw, '\n'))
}

// Remove deletes the file; a missing one is not an error.
func (f GrantFile) Remove() error {
	if err := os.Remove(f.path()); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return nil
}
