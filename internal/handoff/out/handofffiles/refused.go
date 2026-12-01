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

// RefusedLoginFile is agent Agent's credentials the database refused
// through the database relay, in the engine's state directory Dir
// (pgdial.LoginStore): <agent>.relay-refused.json, a 0600 file of the
// engine's user, written atomically, next to the agent's grant. It holds
// only hashes, never a password, so an engine restart does not send a
// refused credential again.
type RefusedLoginFile struct{ Dir, Agent string }

// RefusedLoginFileSuffix follows the agent's name in the file's name.
const RefusedLoginFileSuffix = ".relay-refused.json"

// refusedMaxBytes bounds the file: a few hashes.
const refusedMaxBytes = 8 << 10

// refusedJSON is the file's content.
type refusedJSON struct {
	Refused []string `json:"refused"`
}

func (f RefusedLoginFile) path() string {
	return filepath.Join(f.Dir, f.Agent+RefusedLoginFileSuffix)
}

// Load is the stored hashes, none when there is no file. Only a file this
// process's user owns is read.
func (f RefusedLoginFile) Load() ([]string, error) {
	raw, _, err := config.ReadOwnCredentialLimit(f.path(), refusedMaxBytes)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, nil
	case err != nil:
		return nil, err
	}
	var r refusedJSON
	if err := strictjson.Decode([]byte(raw), &r); err != nil {
		return nil, fmt.Errorf("%s is not a list of refused logins", f.path())
	}
	return r.Refused, nil
}

// Save replaces the file with keys, and removes it when there are none.
func (f RefusedLoginFile) Save(keys []string) error {
	if len(keys) == 0 {
		if err := os.Remove(f.path()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	raw, err := json.Marshal(refusedJSON{Refused: keys})
	if err != nil {
		return err
	}
	if err := os.MkdirAll(f.Dir, cacheDirMode); err != nil {
		return err
	}
	return config.WriteFile(f.path(), append(raw, '\n'))
}
