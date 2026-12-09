package setup

import (
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
)

// How basalt init --remote reaches the database to check the access's role
// (CONTRACT.md, Setup, basalt init --remote, Reaching the database): it asks
// the running engine first, over the agent's socket, since the engine
// already has the access's database path (directly, or through the database
// relay on a web-only network); with no engine running it starts one as
// basalt mcp does; only when no engine checks the access does it log in
// directly. init holds no relay client of its own.

// ErrEngineNotRunning: no engine answered on the agent's socket.
var ErrEngineNotRunning = errors.New("no engine answers on the database access's socket")

// ErrNoEngineCheck: an engine answered but did not check the access (it is
// older, restarting, has no database for the agent yet, or the socket is
// another OS user's).
var ErrNoEngineCheck = errors.New("the engine did not check the access")

// ErrNoEngineStart: this run may not start the engine (a service config,
// root, or a config another OS user owns).
var ErrNoEngineStart = errors.New("basalt init does not start this engine")

// The logins an EngineAccess answers.
const (
	EngineLoginOwn     = "OWN"
	EngineLoginPending = "PENDING"
	EngineLoginRefused = "REFUSED"
)

// EngineAccess is the engine's answer: which credential logs in
// (EngineLoginOwn, EngineLoginPending or EngineLoginRefused), the guard
// version it reads and whether the pending setup is recorded.
type EngineAccess struct {
	Login         string
	GuardVersion  int
	SetupRecorded bool
}

// ReachError is basalt init --remote's refusal when no path reaches the
// database: the cause, the code DATABASE_UNREACHABLE and the next steps an
// agent follows. Nothing changed.
type ReachError struct {
	Cause error
	Steps []toolresult.NextStep
}

// Code is the refusal's code.
func (e *ReachError) Code() string { return CodeDatabaseUnreachable }

func (e *ReachError) Error() string {
	var b strings.Builder
	b.WriteString(e.Cause.Error())
	b.WriteString("\ncode: " + e.Code())
	b.WriteString("\nnext steps:")
	for i, s := range e.Steps {
		fmt.Fprintf(&b, "\n%d. %s %s", i+1, s.Actor, s.Action)
		if s.Tool != "" {
			b.WriteString(" " + s.Tool)
		}
		b.WriteString(": " + s.Text)
	}
	return b.String()
}

func (e *ReachError) Unwrap() error { return e.Cause }

// reachSteps are the steps of a ReachError: status names what keeps the
// engine from the database (the relay, the grant, the engine's start), then
// the person checks the database.
func reachSteps() []toolresult.NextStep {
	steps, err := guidance.NewSteps().
		CallTool(guidance.ToolStatus, nil, "Call status: it says why the engine cannot reach the database, with the steps to fix it.").
		AskPerson("If status shows no problem, ask the person to check that the database is up and that this machine can reach it.").
		EndTurn("End your turn; run basalt init --remote again once the person says the database is reachable.").
		Build()
	if err != nil {
		panic(err) // fixed texts: a test catches a bad one
	}
	return steps
}

// reachError is the ReachError for cause, with what the engine said
// (engineNote, "" for nothing).
func reachError(cause error, engineNote string) error {
	if engineNote != "" {
		cause = fmt.Errorf("%w; %s", cause, engineNote)
	}
	return &ReachError{Cause: cause, Steps: reachSteps()}
}

// engineCheck asks the engine to check the access, starting it when none
// runs and this run may start it. ok is false when no engine checked it;
// note then says why, for the error when the direct login fails too. The
// engine checks its own credential, so it is asked only when the credential
// file names this run's database and role (cred), and not while a
// connect-only setup waits (an engine finishing a confirmation it stopped
// in takes the agent's lock, which this run holds).
func (r *remoteInit) engineCheck(cred *Credential) (a EngineAccess, ok bool, note string) {
	if r.entry == nil || cred == nil || (r.entry.Setup != nil && r.entry.Setup.ConnectOnly()) {
		return EngineAccess{}, false, ""
	}
	socket := config.SocketPath(r.settings.SocketDir, r.f.Agent)
	setupID := ""
	if r.entry.Setup != nil {
		if _, err := uuid.Parse(r.entry.Setup.SetupID); err == nil {
			setupID = r.entry.Setup.SetupID
		}
	}
	a, err := r.askEngine(socket, setupID)
	if errors.Is(err, ErrEngineNotRunning) && r.existed {
		serr := r.env.StartEngine(r.ctx, r.f.ConfigPath, socket, r.prev)
		switch {
		case errors.Is(serr, ErrNoEngineStart):
		case serr != nil:
			return EngineAccess{}, false, "the engine could not be started: " + serr.Error()
		default:
			a, err = r.askEngine(socket, setupID)
		}
	}
	var te *toolresult.ToolError
	switch {
	case err == nil:
		return a, true, ""
	case errors.As(err, &te) && te.Reason == guidance.ReasonAccessRevoked:
		// The access was ended in the BasaltVault account and the engine
		// stopped the agent: status tells the agent to run init for a new
		// link, so the role counts as one that cannot log in, as a refused
		// login does, with no direct login.
		return EngineAccess{Login: EngineLoginRefused}, true, ""
	case errors.Is(err, ErrEngineNotRunning), errors.Is(err, ErrNoEngineCheck):
		return EngineAccess{}, false, ""
	}
	return EngineAccess{}, false, "the engine could not reach it either: " + err.Error()
}

// askEngine is one AskEngine.
func (r *remoteInit) askEngine(socket, setupID string) (EngineAccess, error) {
	return r.env.AskEngine(r.ctx, socket, setupID)
}

// takeEngineAccess applies the engine's answer: the credential that logs
// in, the guard version and whether the pending setup is recorded, then
// moves a .pending credential that logs in for a recorded setup over the
// credential file, as a direct login does.
func (r *remoteInit) takeEngineAccess(a EngineAccess, pending, cred *Credential) error {
	switch a.Login {
	case EngineLoginOwn:
		if cred != nil {
			r.password = cred.Password()
		}
	case EngineLoginPending:
		if pending != nil {
			r.password = pending.Password()
		}
	default:
		return nil // the role cannot log in
	}
	r.loggedIn, r.installed = true, a.GuardVersion
	if r.entry != nil && r.entry.Setup != nil {
		r.recorded = a.SetupRecorded
	}
	if a.Login == EngineLoginPending && r.recorded && pending != nil {
		return r.promote(pending)
	}
	return nil
}

// errDirectUnreachable marks a direct login that did not reach the
// database (directUnreachable).
var errDirectUnreachable = errors.New("the direct login did not reach the database")

// directUnreachable marks err, a direct login's failure that is not a
// refusal, so login reports it as a ReachError.
func directUnreachable(err error) error { return &directError{err} }

type directError struct{ error }

func (e *directError) Unwrap() error        { return e.error }
func (e *directError) Is(target error) bool { return target == errDirectUnreachable }
