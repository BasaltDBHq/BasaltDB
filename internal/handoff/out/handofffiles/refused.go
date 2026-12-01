package handofffiles

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/lib/strictjson"
)

// RefusedLoginFile is agent Agent's credentials the database refused
// through the database relay, in the engine's state directory Dir:
// <agent>.relay-refused.json, a 0600 file of the engine's user, written
// atomically, next to the agent's grant. It holds two lists of keyed
// hashes, never a password: the credentials the agent's login gate
// refused (Load, Save: pgdial.LoginStore), and the .pending credential the
// setup finisher was refused for (PendingRefusals), which a successful
// login does not clear. The hashes are HMAC-SHA256 under the engine's own
// random key (Sum), so the file names no password even to a guess.
// Deleting the file lifts every refusal it holds.
type RefusedLoginFile struct{ Dir, Agent string }

// RefusedLoginFileSuffix follows the agent's name in the file's name.
const RefusedLoginFileSuffix = ".relay-refused.json"

// LoginKeyFile is the engine's key for the refused credentials' hashes, in
// its state directory: 32 random bytes in hex, 0600, made on first use.
const LoginKeyFile = "relay-login.key"

// refusedMaxBytes bounds the file: a few hashes.
const refusedMaxBytes = 8 << 10

// loginKeyBytes is the size of the engine's hash key.
const loginKeyBytes = 32

// refusedJSON is the file's content.
type refusedJSON struct {
	Refused []string `json:"refused,omitempty"`
	Pending []string `json:"pending,omitempty"`
}

// refusedLocks makes one read-change-write of a file at a time in this
// process: the gate and the finisher each change their own list.
var refusedLocks sync.Map

func (f RefusedLoginFile) path() string {
	return filepath.Join(f.Dir, f.Agent+RefusedLoginFileSuffix)
}

func (f RefusedLoginFile) lock() func() {
	m, _ := refusedLocks.LoadOrStore(f.path(), &sync.Mutex{})
	mu, _ := m.(*sync.Mutex)
	mu.Lock()
	return mu.Unlock
}

// read is the file's content, empty when there is no file. Only a file
// this process's user owns is read.
func (f RefusedLoginFile) read() (refusedJSON, error) {
	raw, _, err := config.ReadOwnCredentialLimit(f.path(), refusedMaxBytes)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return refusedJSON{}, nil
	case err != nil:
		return refusedJSON{}, err
	}
	var r refusedJSON
	if err := strictjson.Decode([]byte(raw), &r); err != nil {
		return refusedJSON{}, fmt.Errorf("%s is not a list of refused logins", f.path())
	}
	return r, nil
}

// change applies edit to the file's content and writes it, or removes the
// file when both lists are empty.
func (f RefusedLoginFile) change(edit func(*refusedJSON)) error {
	unlock := f.lock()
	defer unlock()
	r, err := f.read()
	if err != nil {
		// An unreadable file is replaced: it refuses nothing it cannot read.
		r = refusedJSON{}
	}
	edit(&r)
	if len(r.Refused) == 0 && len(r.Pending) == 0 {
		if err := os.Remove(f.path()); err != nil && !errors.Is(err, fs.ErrNotExist) {
			return err
		}
		return nil
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(f.Dir, cacheDirMode); err != nil {
		return err
	}
	return config.WriteFile(f.path(), append(raw, '\n'))
}

// Load is the login gate's refused credentials, none when there is no file.
func (f RefusedLoginFile) Load() ([]string, error) {
	r, err := f.read()
	return r.Refused, err
}

// Save replaces the login gate's refused credentials.
func (f RefusedLoginFile) Save(keys []string) error {
	return f.change(func(r *refusedJSON) { r.Refused = keys })
}

// Sum is the HMAC-SHA256 of b under the engine's key, in hex: the key file
// in Dir is read, or made with fresh random bytes when there is none.
func (f RefusedLoginFile) Sum(b []byte) (string, error) {
	key, err := f.key()
	if err != nil {
		return "", err
	}
	m := hmac.New(sha256.New, key)
	m.Write(b)
	return hex.EncodeToString(m.Sum(nil)), nil
}

// key is the engine's hash key, made on first use.
func (f RefusedLoginFile) key() ([]byte, error) {
	path := filepath.Join(f.Dir, LoginKeyFile)
	unlock := f.lock()
	defer unlock()
	raw, _, err := config.ReadOwnCredentialLimit(path, refusedMaxBytes)
	if err == nil {
		key, derr := hex.DecodeString(strings.TrimSpace(raw))
		if derr == nil && len(key) == loginKeyBytes {
			return key, nil
		}
		return nil, fmt.Errorf("%s is not a key", path)
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	key := make([]byte, loginKeyBytes)
	if _, err := rand.Read(key); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(f.Dir, cacheDirMode); err != nil {
		return nil, err
	}
	if err := config.WriteFile(path, []byte(hex.EncodeToString(key)+"\n")); err != nil {
		return nil, err
	}
	return key, nil
}

// PendingRefusals is the file's .pending list (handoff.PendingRefusals):
// the .pending credential the database refused through the relay.
type PendingRefusals struct{ File RefusedLoginFile }

// Sum is the file's keyed hash.
func (p PendingRefusals) Sum(b []byte) (string, error) { return p.File.Sum(b) }

// Refused is the refused .pending credential's key, "" for none.
func (p PendingRefusals) Refused() (string, error) {
	r, err := p.File.read()
	if err != nil || len(r.Pending) == 0 {
		return "", err
	}
	return r.Pending[len(r.Pending)-1], nil
}

// SetRefused records key as the refused .pending credential; "" clears it.
func (p PendingRefusals) SetRefused(key string) error {
	return p.File.change(func(r *refusedJSON) {
		r.Pending = nil
		if key != "" {
			r.Pending = []string{key}
		}
	})
}
