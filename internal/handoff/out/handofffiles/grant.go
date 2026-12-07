package handofffiles

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant"
	"github.com/basaltdbhq/basaltdb/internal/lib/strictjson"
)

// GrantFile is agent Agent's database relay grant in the engine's state
// directory Dir (handoff.GrantFile): <agent>.relay-grant.json, a 0600 file
// of the engine's user, written atomically. It names the person's database
// host: it is read with the credential file's rules and never logged.
type GrantFile struct{ Dir, Agent string }

// GrantFileSuffix follows the agent's name in the grant's file name.
const GrantFileSuffix = ".relay-grant.json"

// grantMaxBytes bounds the file: a grant is well under 2 KiB.
const grantMaxBytes = 8 << 10

// grantJSON is the file's content: the grant and, once a renewal was
// refused because the access ended, why (REVOKED or ACCOUNT_DELETED), so a
// restart keeps the agent stopped without asking again; or, with no grant,
// the database of a grant the connect service no longer accepted, so a
// restart keeps ACCESS_UNLINKED (CONTRACT.md, Accounts on the connect
// service, A grant for a direct access).
type grantJSON struct {
	Grant    string        `json:"grant"`
	Refused  string        `json:"refused,omitempty"`
	Unlinked *unlinkedJSON `json:"unlinked,omitempty"`
}

// unlinkedJSON is an unlinked grant's database.
type unlinkedJSON struct {
	Host string `json:"host"`
	Port int    `json:"port"`
}

func (f GrantFile) path() string { return filepath.Join(f.Dir, f.Agent+GrantFileSuffix) }

// Load is what the file keeps, empty when there is no file. Only a file
// this process's user owns is read; a root engine never opens grants.
func (f GrantFile) Load() (relaygrant.Stored, error) {
	raw, _, err := config.ReadOwnCredentialLimit(f.path(), grantMaxBytes)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return relaygrant.Stored{}, nil
	case err != nil:
		return relaygrant.Stored{}, err
	}
	var g grantJSON
	if err := strictjson.Decode([]byte(raw), &g); err != nil {
		return relaygrant.Stored{}, fmt.Errorf("%s is not a stored grant", f.path())
	}
	s := relaygrant.Stored{Token: g.Grant, Refused: g.Refused}
	if g.Unlinked != nil {
		s.Unlinked = &relaygrant.Unlinked{Host: g.Unlinked.Host, Port: g.Unlinked.Port}
	}
	return s, nil
}

// Save replaces the file with s, making the state directory when it is
// missing.
func (f GrantFile) Save(s relaygrant.Stored) error {
	g := grantJSON{Grant: s.Token, Refused: s.Refused}
	if s.Unlinked != nil {
		g.Unlinked = &unlinkedJSON{Host: s.Unlinked.Host, Port: s.Unlinked.Port}
	}
	raw, err := json.Marshal(g)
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
