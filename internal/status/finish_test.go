package status

import (
	"context"
	"errors"
	"os"
	"os/user"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	mcpcontract "github.com/basaltdbhq/basaltdb/api/mcp"
	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/guardmodel"
	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
	"github.com/basaltdbhq/basaltdb/internal/handoff"
)

// This file tests finishing a setup on the engine
// (CONTRACT.md, Setup, On the engine; RI-10): the setup is
// cleared from engine.json only when the database, read with the agent's
// own credential, shows its setupId recorded, and the tools are served
// right after, with no restart.

// finishCall is one call of fakeFinisher.Finish.
type finishCall struct {
	id      string
	promote bool
}

// fakeFinisher answers PendingRecorded as set and records Finish calls.
type fakeFinisher struct {
	mu                    sync.Mutex
	pendingRecorded, has  bool
	pendingErr, finishErr error
	calls                 []finishCall
	// ownFirst is the relay path's order; pendingReads counts the reads
	// with the .pending credential.
	ownFirst     bool
	pendingReads int
}

func (f *fakeFinisher) PendingRecorded(context.Context, uuid.UUID) (bool, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.pendingReads++
	return f.pendingRecorded, f.has, f.pendingErr
}

func (f *fakeFinisher) OwnFirst() bool { return f.ownFirst }

func (f *fakeFinisher) reads() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.pendingReads
}

func (f *fakeFinisher) Finish(_ context.Context, id string, promote bool) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = append(f.calls, finishCall{id: id, promote: promote})
	return f.finishErr
}

func (f *fakeFinisher) finished() []finishCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]finishCall(nil), f.calls...)
}

// finishing is a service with a pending setup, the probe and finisher given
// and n passkeys.
func finishing(probe *fakeProbe, fin *fakeFinisher, setup *config.Setup, passkeys int) *Service {
	return newService(func(s *settings) {
		s.deps.Probe = probe
		s.deps.Finisher = fin
		s.deps.Passkeys = keys{n: passkeys}
		s.deps.Setup = setup
	})
}

func pendingInstall() *config.Setup {
	return pendingSetup(guardmodel.SetupInstall, statusNow.Add(time.Hour))
}

// Each check the clear depends on, failing alone: nothing is cleared, the
// tools stay held, and status still reports the pending setup.
func TestASetupIsClearedOnlyWhenTheDatabaseShowsItRecorded(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name  string
		probe *fakeProbe
		fin   *fakeFinisher
		// held: the tools answer SETUP_PENDING (else another UNAVAILABLE).
		held bool
	}{
		{"the role cannot log in yet", &fakeProbe{err: errNoRole, recordedErr: errNoRole}, &fakeFinisher{}, true},
		{"the role logs in but the setup is not recorded", &fakeProbe{st: currentGuard()}, &fakeFinisher{}, true},
		{"the database cannot be reached", &fakeProbe{err: context.DeadlineExceeded, recordedErr: context.DeadlineExceeded}, &fakeFinisher{}, false},
		{
			"the pending credential is refused and the engine's finds nothing",
			&fakeProbe{err: errNoRole, recordedErr: errNoRole}, &fakeFinisher{has: false}, true,
		},
		{
			"the pending credential logs in but the setup is not recorded",
			&fakeProbe{err: errNoRole, recordedErr: errNoRole}, &fakeFinisher{has: true}, true,
		},
		{
			"the pending credential's read fails",
			&fakeProbe{err: errNoRole, recordedErr: errNoRole}, &fakeFinisher{pendingRecorded: true, has: true, pendingErr: errors.New("mode 644")}, true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			svc := finishing(tc.probe, tc.fin, pendingInstall(), 1)
			err := svc.Admit(context.Background())
			require.Error(t, err)
			if tc.held {
				var se *guidance.SetupError
				require.ErrorAs(t, err, &se)
			}
			r, err := svc.Status(context.Background())
			require.NoError(t, err)
			require.Equal(t, "PENDING", r.Setup.State)
			require.Empty(t, tc.fin.finished(), "nothing is cleared")
			require.NotNil(t, svc.setupWatch().Pending(), "the setup stays pending")
		})
	}
}

// After the setup ran, status finds it recorded with the engine's
// own credential: it clears it, reports DONE, and the tools are served
// without a restart. A missing passkey is NO_PASSKEY, a usual problem, not
// a setup that never finishes (RI-10).
func TestAfterTheSetupStatusClearsItAndTheToolsAreServed(t *testing.T) {
	t.Parallel()
	setup := pendingInstall()
	probe := &fakeProbe{err: errNoRole, recordedErr: errNoRole}
	fin := &fakeFinisher{}
	svc := finishing(probe, fin, setup, 0)
	// Every call but status is held until the setup is recorded.
	var held *guidance.SetupError
	require.ErrorAs(t, svc.Admit(context.Background()), &held)
	require.Equal(t, testFingerprint, held.Fingerprint)

	// The person ran the code on their computer.
	id := uuid.MustParse(setup.SetupID)
	probe.err, probe.recordedErr, probe.recorded = nil, nil, true
	probe.st = currentGuard()
	probe.latest = &guardmodel.AgentSetup{SetupID: id, Kind: guardmodel.SetupInstall}

	r, err := svc.Status(context.Background())
	require.NoError(t, err)
	require.Equal(t, guidance.SetupStatus{State: handoff.SetupDone, SetupID: setup.SetupID, Kind: guardmodel.SetupInstall}, r.Setup)
	require.Equal(t, []finishCall{{id: setup.SetupID, promote: false}}, fin.finished())
	require.Nil(t, svc.setupWatch().Pending(), "forgotten in memory too")
	p := findProblem(t, r, "NO_PASSKEY")
	require.Equal(t, mcpcontract.SeverityError, p.Severity)
	require.False(t, r.Ready, "nothing held can be approved yet")
	// Not ready holds no tool: reads and writes under the hold limit run.

	require.NoError(t, svc.Admit(context.Background()), "served with no restart")

	// Once cleared, a call reads no setup and clears nothing more.
	probe.recorded = false
	require.NoError(t, svc.Admit(context.Background()))
	require.Len(t, fin.finished(), 1)
}

// A rotation waits in the .pending credential: when it logs in and finds the
// setup, the engine promotes it and clears the setup, even though its own
// password no longer works.
func TestAPendingCredentialThatFindsTheSetupIsPromoted(t *testing.T) {
	t.Parallel()
	setup := pendingSetup(guardmodel.SetupAgent, statusNow.Add(time.Hour))
	probe := &fakeProbe{st: currentGuard(), recordedErr: errNoRole}
	fin := &fakeFinisher{pendingRecorded: true, has: true}
	svc := finishing(probe, fin, setup, 1)

	r, err := svc.Status(context.Background())
	require.NoError(t, err)
	require.Equal(t, []finishCall{{id: setup.SetupID, promote: true}}, fin.finished())
	require.Nil(t, svc.setupWatch().Pending())
	require.NotEqual(t, "PENDING", r.Setup.State)
}

// On the database relay path the engine's own credential reads first: the
// .pending credential, which the database refuses until the person runs
// the code, logs in only when the own one shows the setup recorded or is
// refused (the code changed the password). A read that finds the setup not
// recorded sends no .pending login at all.
func TestOnTheRelayPathThePendingCredentialComesAfterTheOwn(t *testing.T) {
	t.Parallel()
	setup := pendingSetup(guardmodel.SetupAgent, statusNow.Add(time.Hour))

	probe := &fakeProbe{st: currentGuard()}
	fin := &fakeFinisher{ownFirst: true}
	svc := finishing(probe, fin, setup, 1)
	r, err := svc.Status(context.Background())
	require.NoError(t, err)
	require.Equal(t, "PENDING", r.Setup.State)
	require.Zero(t, fin.reads(), "not recorded yet: no .pending login")

	probe.recorded = true
	fin.pendingRecorded, fin.has = true, true
	_, err = svc.Status(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, fin.reads())
	require.Equal(t, []finishCall{{id: setup.SetupID, promote: true}}, fin.finished(), "recorded: the .pending credential is promoted")

	probe = &fakeProbe{st: currentGuard(), recordedErr: errNoRole}
	fin = &fakeFinisher{ownFirst: true, pendingRecorded: true, has: true}
	svc = finishing(probe, fin, pendingSetup(guardmodel.SetupAgent, statusNow.Add(time.Hour)), 1)
	_, err = svc.Status(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, fin.reads(), "the own credential refused: the code ran")
	require.Len(t, fin.finished(), 1)
	require.True(t, fin.finished()[0].promote)
}

// A promotion that fails leaves the engine on its old password, and a lock
// held by basalt init --remote is transient: the setup stays pending in
// memory and the next call tries again. A clear that fails otherwise (the
// config cannot be written) still serves the agent: the database decides,
// not the file.
func TestAFailedFinishIsTriedAgainWhenItCanStillWork(t *testing.T) {
	t.Parallel()
	ctx := context.Background()

	for name, fin := range map[string]*fakeFinisher{
		"promotion failed": {pendingRecorded: true, has: true, finishErr: errors.New("the .pending file changed")},
		"lock held":        {finishErr: config.ErrLocked},
	} {
		svc := finishing(&fakeProbe{st: currentGuard(), recorded: true}, fin, pendingInstall(), 1)
		require.NoError(t, svc.Admit(ctx), "%s: recorded, so served", name)
		require.NotNil(t, svc.setupWatch().Pending(), name)
		require.NoError(t, svc.Admit(ctx), name)
		require.Len(t, fin.finished(), 2, "%s: tried again", name)
	}

	fin := &fakeFinisher{finishErr: errors.New("read-only file system")}
	svc := finishing(&fakeProbe{st: currentGuard(), recorded: true}, fin, pendingInstall(), 1)
	require.NoError(t, svc.Admit(ctx))
	require.Nil(t, svc.setupWatch().Pending())
	require.NoError(t, svc.Admit(ctx))
	require.Len(t, fin.finished(), 1)
}

// The heartbeat finishes a pending AGENT or UPGRADE setup too, which never
// holds the tools, so a rotation is picked up when nobody calls status.
func TestTheHeartbeatFinishesAChangeSetup(t *testing.T) {
	t.Parallel()
	setup := pendingSetup(guardmodel.SetupUpgrade, statusNow.Add(time.Hour))
	fin := &fakeFinisher{}
	svc := finishing(&fakeProbe{st: currentGuard(), recorded: true}, fin, setup, 1)
	require.NoError(t, svc.Admit(context.Background()))
	require.Empty(t, fin.finished(), "a call does not look for a change setup")
	require.NoError(t, svc.AdmitTick(context.Background()))
	require.Equal(t, []finishCall{{id: setup.SetupID}}, fin.finished())
}

// countingProbe counts the reads of the pending setup.
type countingProbe struct {
	*fakeProbe
	mu    sync.Mutex
	reads int
}

func (p *countingProbe) SetupRecorded(ctx context.Context, id uuid.UUID) (bool, error) {
	p.mu.Lock()
	p.reads++
	p.mu.Unlock()
	return p.fakeProbe.SetupRecorded(ctx, id)
}

func (p *countingProbe) count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.reads
}

// Held calls trust a not-recorded answer for a few seconds, so a burst of
// calls costs one read; status always reads afresh.
func TestHeldCallsTrustANotRecordedAnswerBriefly(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	probe := &countingProbe{fakeProbe: &fakeProbe{err: errNoRole, recordedErr: errNoRole}}
	now := statusNow
	svc := newService(func(s *settings) {
		s.deps.Probe, s.deps.Finisher, s.deps.Setup = probe, &fakeFinisher{}, pendingInstall()
		s.core.Now = func() time.Time { return now }
	})

	for range 5 {
		require.Error(t, svc.Admit(ctx))
	}
	require.Equal(t, 1, probe.count(), "one read for the burst")

	_, err := svc.Status(ctx)
	require.NoError(t, err)
	require.Equal(t, 2, probe.count(), "status reads afresh")

	now = now.Add((5 * time.Second))
	require.Error(t, svc.Admit(ctx))
	require.Equal(t, 3, probe.count(), "read again once the answer is old")
}

// A lock file the engine cannot open is reported, not retried in silence,
// and the setup stays pending until a try opens it (CONTRACT.md, Lock
// files).
func TestUnusableLockFileIsAStatusProblem(t *testing.T) {
	t.Parallel()
	const lock = "/etc/basalt/engine.json.lock"
	fin := &fakeFinisher{finishErr: &config.LockUnusableError{Path: lock, Err: os.ErrPermission}}
	svc := newService(func(s *settings) {
		s.deps.Probe = &fakeProbe{st: currentGuard(), recorded: true}
		s.deps.Setup = pendingSetup(guardmodel.SetupAgent, statusNow.Add(time.Hour))
		s.deps.Finisher = fin
	})

	r, err := svc.Status(context.Background())
	require.NoError(t, err)
	var found *guidance.Problem
	for i := range r.Problems {
		if r.Problems[i].Code == "LOCK_FILE_UNUSABLE" {
			found = &r.Problems[i]
		}
	}
	require.NotNil(t, found, "%+v", r.Problems)
	require.Contains(t, found.PersonMessage, lock)
	require.Equal(t, "sudo chown "+engineUserNameOf()+" "+lock, found.NextSteps[0].Command)
	require.Equal(t, toolresult.ActorPerson, found.NextSteps[0].Actor)
	require.NotNil(t, svc.setupWatch().Pending(), "still pending: the next call tries again")

	fin.mu.Lock()
	fin.finishErr = nil
	fin.mu.Unlock()
	r, err = svc.Status(context.Background())
	require.NoError(t, err)
	for _, p := range r.Problems {
		require.NotEqual(t, "LOCK_FILE_UNUSABLE", p.Code, "fixed: no problem")
	}
	require.Nil(t, svc.setupWatch().Pending(), "finished once the lock opens")
	require.Len(t, fin.finished(), 2)
}

// engineUserNameOf is the engine's OS user, by name when it has one, else
// its uid: what the lock file's chown command names.
func engineUserNameOf() string {
	if u, err := user.Current(); err == nil && u.Username != "" {
		return u.Username
	}
	return strconv.Itoa(os.Geteuid())
}
