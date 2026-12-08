package handoff

import (
	"context"
	"fmt"

	"github.com/google/uuid"

	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
)

// The check of the access's role that basalt init --remote asks the running
// engine for over the agent's socket (CONTRACT.md, Setup, basalt init
// --remote): the engine logs in on its own database path, directly or
// through the database relay, so init needs no connection of its own to
// the database. init keeps every decision and every file change; the
// engine only reads.

// The logins an AccessCheck answers.
const (
	// AccessOwn: the engine's own credential logs in.
	AccessOwn = "OWN"
	// AccessPending: the engine's own credential is refused and the
	// .pending one logs in.
	AccessPending = "PENDING"
	// AccessRefused: the database refuses every credential tried.
	AccessRefused = "REFUSED"
)

// AccessAnswer is what an AccessCheck found: which credential logs in, the
// guard version it reads and whether the pending setup is recorded.
type AccessAnswer struct {
	Login         string
	GuardVersion  int
	SetupRecorded bool
}

// OwnAccess reads the database with the engine's own credential, on the
// agent's pool: the agent's database path, and the relay's login rules.
// Its errors are the store's mapped errors (a refused credential is
// ReasonCredentialRejected).
type OwnAccess interface {
	GuardVersion(ctx context.Context) (int, error)
	SetupRecorded(ctx context.Context, id uuid.UUID) (bool, error)
}

// PendingAccess logs in with the agent's .pending credential (*Finisher):
// has is false when there is none for the engine's database and role, or
// the database refuses it.
type PendingAccess interface {
	PendingAccess(ctx context.Context, id uuid.UUID) (recorded, has bool, version int, err error)
}

// AccessCheck is one agent's check: its own credential first, then, only
// when the database refuses that one, the .pending credential (on the relay
// path each wrong password counts against an address every relay user
// shares, so the order is the engine's and never init's).
type AccessCheck struct {
	Own     OwnAccess
	Pending PendingAccess
}

// Check checks the access for the pending setup setupID ("" when none). An
// error is the store's error as the agent's tools give it (a
// *toolresult.ToolError): the database could not be reached, which init
// reports with its own steps.
func (c AccessCheck) Check(ctx context.Context, setupID string) (AccessAnswer, error) {
	id := uuid.Nil
	if setupID != "" {
		parsed, err := uuid.Parse(setupID)
		if err != nil {
			return AccessAnswer{}, fmt.Errorf("setup id %q is not a UUID", setupID)
		}
		id = parsed
	}
	version, err := c.Own.GuardVersion(ctx)
	switch {
	case err == nil:
		recorded := false
		if id != uuid.Nil {
			if recorded, err = c.Own.SetupRecorded(ctx, id); err != nil {
				return AccessAnswer{}, toolError(err)
			}
		}
		return AccessAnswer{Login: AccessOwn, GuardVersion: version, SetupRecorded: recorded}, nil
	case toolError(err).Reason != guidance.ReasonCredentialRejected:
		return AccessAnswer{}, toolError(err)
	}
	if c.Pending == nil {
		return AccessAnswer{Login: AccessRefused}, nil
	}
	recorded, has, version, err := c.Pending.PendingAccess(ctx, id)
	switch {
	case err != nil:
		return AccessAnswer{}, toolError(err)
	case !has:
		return AccessAnswer{Login: AccessRefused}, nil
	}
	return AccessAnswer{Login: AccessPending, GuardVersion: version, SetupRecorded: recorded}, nil
}

// toolError is a store's error as the agent's tools give it.
func toolError(err error) *toolresult.ToolError { return guidance.ErrorMap{}.ToolError(err) }
