package handoff

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/setup"
)

// pendingLoginTimeout bounds the login with the .pending credential.
const pendingLoginTimeout = 15 * time.Second

// maxPendingBytes bounds a .pending credential as stored, surrounding space
// included, as basalt init --remote bounds the one it reads.
const maxPendingBytes = 4096

// LoginTarget is a credential without its password.
type LoginTarget struct {
	Host     string
	Port     uint16
	Database string
	User     string
}

// Finisher is agent.SetupFinisher for one agent of the engine: its config
// entry, its credential file and the pool the engine serves it on.
type Finisher struct {
	Agent, ConfigPath, CredFile string
	Files                       FinishFiles
	// Login is who the engine's credential logs in as and where: a
	// .pending credential is used only for the same.
	Login LoginTarget
	// Parse reads a credential's target and password. Its error is
	// replaced, since a parse error can echo the URL and its password.
	Parse func(dsn string) (LoginTarget, string, error)
	// Connect logs in with dsn. A refused login is one setup.LoginRefused
	// reports, read through Errors.
	Connect func(ctx context.Context, dsn string) (AgentLogin, error)
	// Errors reads the server's message of a refused login (Supabase's
	// pooler not knowing the role); internal/app gives the Postgres
	// adapter's. It is read only for an internal_error answer.
	Errors setup.DBErrors
	// Password is what the pool logs in with; Reset drops its connections
	// so the next ones log in with a promoted password.
	Password interface{ Set(string) }
	Reset    func()
	Log      *slog.Logger
	// RelayPath: the agent's connections go through the database relay,
	// whose address every relay user shares and a host may ban after wrong
	// passwords. The .pending credential is then tried only after the
	// engine's own credential shows the setup recorded or is refused
	// (OwnFirst), and a .pending credential the database refused is not
	// tried again until the file changes.
	RelayPath bool
	// Refusals keeps the refused .pending credential across engine
	// restarts on the relay path; nil keeps it in memory only.
	Refusals PendingRefusals
	// Check is the agent's .pending check for the engine's run, shared by
	// every Finisher built for the agent, so an old and a new one during a
	// rebuild never check at the same time; nil is this Finisher's own.
	Check *PendingCheck

	mu sync.Mutex
	// pending is the .pending credential last seen to log in and find the
	// pending setup recorded: what Finish promotes.
	pending *pendingCredential
	// promoted is the setup whose credential was promoted last: a second
	// finisher of the same setup (concurrent calls) finds it done.
	promoted string
	// warnedOtherDB is the setup the other-database warning was logged for,
	// so it is logged once per setup, not on every call.
	warnedOtherDB uuid.UUID
	// own is the .pending check when Check is nil.
	own PendingCheck
}

// PendingCheck is one agent's .pending check on the relay path: one at a
// time, from the check of a refusal to the record of the login's answer,
// so two concurrent checks send one login, and the .pending credential
// the database refused (pendingKey), "" when none, which is not tried
// again. Make one per agent for the engine's run (NewPendingCheck).
type PendingCheck struct {
	mu      sync.Mutex
	refused string
}

// NewPendingCheck is an agent's PendingCheck.
func NewPendingCheck() *PendingCheck { return &PendingCheck{} }

// check is the Finisher's PendingCheck.
func (f *Finisher) check() *PendingCheck {
	if f.Check != nil {
		return f.Check
	}
	return &f.own
}

// PendingRefusals keeps the .pending credential the database refused
// through the database relay, as a keyed hash, across engine restarts
// (handofffiles.PendingRefusals). A successful login of the engine's own
// credential does not clear it; another .pending file, or none, does.
type PendingRefusals interface {
	// Sum is the store's keyed hash of b (HMAC-SHA256 under the engine's
	// own key).
	Sum(b []byte) (string, error)
	// Refused is the refused .pending credential's key, "" for none.
	Refused() (string, error)
	// SetRefused records key; "" clears it.
	SetRefused(key string) error
}

// OwnFirst reports whether the .pending credential is tried only after the
// engine's own credential (the relay path).
func (f *Finisher) OwnFirst() bool { return f.RelayPath }

// pendingKey stands for a .pending credential as read: the file's
// identity (its time and size) and its password, so a new file or a new
// password is tried anew. With Refusals it is the store's keyed hash;
// without, or when it cannot hash, a hash kept in memory only.
func (f *Finisher) pendingKey(fi os.FileInfo, password string) string {
	b := []byte("basalt-relay-pending\x00" + fi.ModTime().UTC().Format(time.RFC3339Nano) + "\x00" + strconv.FormatInt(fi.Size(), 10) + "\x00" + password)
	if f.Refusals != nil {
		if sum, err := f.Refusals.Sum(b); err == nil {
			return sum
		}
	}
	sum := sha256.Sum256(b)
	return "mem:" + hex.EncodeToString(sum[:])
}

// pendingRefused reports whether the .pending credential key was refused
// before, in this run or, with Refusals, before a restart. The check's lock
// is held.
func (f *Finisher) pendingRefused(key string) bool {
	refused := f.check().refused == key
	if refused || f.Refusals == nil {
		return refused
	}
	stored, err := f.Refusals.Refused()
	return err == nil && stored == key
}

// setPendingRefused records key as the refused .pending credential, ""
// for none: in memory for the run, and in Refusals unless keep is unset (a
// pooler's unknown-user answer, which a pooler may give for a moment). The
// check's lock is held.
func (f *Finisher) setPendingRefused(key string, keep bool) {
	f.check().refused = key
	if !keep || f.Refusals == nil || strings.HasPrefix(key, "mem:") {
		// Not kept, no store, or it could not hash: an unkeyed hash never
		// reaches a file.
		return
	}
	if stored, err := f.Refusals.Refused(); err == nil && stored == key {
		return
	}
	if err := f.Refusals.SetRefused(key); err != nil {
		f.Log.Warn("record the refused pending credential", "err", err)
	}
}

type pendingCredential struct {
	setupID  string
	file     os.FileInfo
	password string
}

// errInvalidCredential stands for a parse error, which can echo the URL and
// its password.
var errInvalidCredential = errors.New("the credential is not a valid Postgres URL")

// PendingRecorded logs in with <credentialFile>.pending, read without
// following a link and only when this process's user owns it with mode
// 0600, when it names the same database and role as the engine's own.
func (f *Finisher) PendingRecorded(ctx context.Context, id uuid.UUID) (recorded, has bool, err error) {
	recorded, has, _, err = f.pendingLogin(ctx, id, false)
	return recorded, has, err
}

// PendingAccess is PendingRecorded that also reads, with the .pending
// credential, the guard version (basalt init --remote's check, AccessCheck).
func (f *Finisher) PendingAccess(ctx context.Context, id uuid.UUID) (recorded, has bool, version int, err error) {
	return f.pendingLogin(ctx, id, true)
}

// pendingLogin is PendingRecorded, reading the guard version too when
// withVersion is set (0 otherwise).
func (f *Finisher) pendingLogin(ctx context.Context, id uuid.UUID, withVersion bool) (recorded, has bool, version int, err error) {
	path := f.CredFile + config.PendingSuffix
	if f.RelayPath {
		// One check at a time, from the refusal's check to its record.
		c := f.check()
		c.mu.Lock()
		defer c.mu.Unlock()
	}
	dsn, fi, err := f.Files.ReadPending(maxPendingBytes)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		if f.RelayPath {
			// No .pending file: no refusal stands.
			f.setPendingRefused("", true)
		}
		return false, false, 0, nil
	case err != nil:
		return false, false, 0, err
	}
	target, password, err := f.Parse(dsn)
	if err != nil {
		return false, false, 0, fmt.Errorf("%s: %w", path, errInvalidCredential)
	}
	if target != f.Login {
		// A code for another database: basalt init --remote moves it over
		// on its next run, and the engine picks it up when restarted.
		f.warnOtherDB(id, path)
		return false, false, 0, nil
	}
	var key string
	if f.RelayPath {
		key = f.pendingKey(fi, password)
		if f.pendingRefused(key) {
			// Refused once through the relay: one wrong password per
			// .pending credential, never one per call or per restart.
			return false, false, 0, nil
		}
	}
	ctx, cancel := context.WithTimeout(ctx, pendingLoginTimeout)
	defer cancel()
	conn, err := f.Connect(ctx, dsn)
	switch {
	case setup.LoginRefused(f.Errors, err):
		if f.RelayPath {
			f.setPendingRefused(key, setup.SQLStateOf(err) != setup.SQLStateInternal)
		}
		return false, false, 0, nil // the person has not run the code yet
	case err != nil:
		return false, false, 0, err
	}
	defer conn.Close(ctx)
	if f.RelayPath {
		// This .pending credential logs in: an older refusal is gone.
		f.setPendingRefused("", true)
	}
	if withVersion {
		if version, err = conn.GuardVersion(ctx); err != nil {
			return false, true, 0, err
		}
	}
	if id != uuid.Nil {
		if recorded, err = conn.SetupRecorded(ctx, id); err != nil {
			return false, true, version, err
		}
	}
	if recorded {
		f.mu.Lock()
		f.pending = &pendingCredential{setupID: id.String(), file: fi, password: password}
		f.mu.Unlock()
	}
	return recorded, true, version, nil
}

// Finish takes the agent's lock, the one basalt init --remote takes, then
// promotes the .pending credential when asked and clears setup id from
// engine.json. A lock held elsewhere is an error: the next call tries again.
func (f *Finisher) Finish(_ context.Context, id string, promote bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	unlock, err := f.Files.Lock()
	if err != nil {
		return err
	}
	defer unlock()
	if promote {
		if err := f.promote(id); err != nil {
			return err
		}
	}
	cleared, err := f.Files.ClearSetup(f.Agent, id)
	if err != nil {
		return fmt.Errorf("clear the setup from %s: %w", f.ConfigPath, err)
	}
	f.Log.Info("the database access's setup is recorded; serving it", "setupId", id, "clearedFromConfig", cleared, "promotedCredential", promote)
	return nil
}

// warnOtherDB logs, once per setup, that the .pending credential names
// another database or role than the engine's.
func (f *Finisher) warnOtherDB(id uuid.UUID, path string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.warnedOtherDB == id {
		return
	}
	f.warnedOtherDB = id
	f.Log.Warn("the pending credential names another database or role than the engine's; restart the engine after the setup ran",
		"path", path, "setupId", id)
}

// promote moves the .pending credential of setup id over the credential
// file, once the .pending path still names the file that logged in (a
// regular file with one link), then has the pool log in with its password.
// A setup whose credential was already promoted (by a concurrent call) is
// done. f.mu is held.
func (f *Finisher) promote(id string) error {
	p := f.pending
	switch {
	case p == nil && f.promoted == id:
		return nil
	case p == nil || p.setupID != id:
		return errors.New("no pending credential logged in for this setup")
	}
	if err := f.Files.Promote(p.file); err != nil {
		return err
	}
	f.pending, f.promoted = nil, id
	f.Password.Set(p.password)
	f.Reset()
	return nil
}
