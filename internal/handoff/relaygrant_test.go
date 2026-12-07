package handoff

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant/relaygranttest"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
)

const (
	grantEngine = "AAAAAAAAAAAAAAAAAAAAAA"
	grantHost   = "aws-0-eu-west-1.pooler.supabase.com"
	grantPort   = 6543
)

var grantAddr = setupcode.Address{Host: grantHost, Port: grantPort, Database: "postgres"}

// memGrantFile is the grant file in memory.
type memGrantFile struct {
	mu       sync.Mutex
	token    string
	refused  string
	unlinked *relaygrant.Unlinked
	path     string
	saves    int
}

func (f *memGrantFile) Load() (relaygrant.Stored, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return relaygrant.Stored{Token: f.token, Refused: f.refused, Unlinked: f.unlinked, Path: f.path}, nil
}

func (f *memGrantFile) Save(s relaygrant.Stored) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.token, f.refused, f.unlinked, f.path, f.saves = s.Token, s.Refused, s.Unlinked, s.Path, f.saves+1
	return nil
}

func (f *memGrantFile) Remove() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.token, f.refused, f.unlinked, f.path = "", "", nil, ""
	return nil
}

// stored is the file's grant and refusal.
func (f *memGrantFile) stored() (token, refused string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.token, f.refused
}

// fakeRenewer answers each renewal with next(token), and records the
// tokens it was sent.
type fakeRenewer struct {
	mu    sync.Mutex
	calls []string
	next  func(token string) (string, error)
}

func (r *fakeRenewer) Renew(_ context.Context, token string) (string, error) {
	r.mu.Lock()
	r.calls = append(r.calls, token)
	r.mu.Unlock()
	return r.next(token)
}

func (r *fakeRenewer) count() int { r.mu.Lock(); defer r.mu.Unlock(); return len(r.calls) }

// fakeClock is a clock the test moves.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time       { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *fakeClock) add(d time.Duration)  { c.mu.Lock(); defer c.mu.Unlock(); c.t = c.t.Add(d) }
func (c *fakeClock) set(t time.Time)      { c.mu.Lock(); defer c.mu.Unlock(); c.t = t }
func newFakeClock(t time.Time) *fakeClock { return &fakeClock{t: t} }
func grantToken(t *testing.T, issued time.Time) string {
	t.Helper()
	return grantTokenFor(t, grantEngine, grantHost, grantPort, issued)
}

func grantTokenFor(t *testing.T, engine, host string, port int, issued time.Time) string {
	t.Helper()
	c := relaygranttest.For(engine, host, port)
	c.Iat, c.Exp = issued.Unix(), issued.Add(24*time.Hour).Unix()
	return relaygranttest.Token(t, c)
}

type grantsFixture struct {
	g       *RelayGrants
	file    *memGrantFile
	renewer *fakeRenewer
	clock   *fakeClock
	logs    *bytes.Buffer
}

func newGrantsFixture(t *testing.T, stored string, next func(string) (string, error)) grantsFixture {
	t.Helper()
	f := grantsFixture{file: &memGrantFile{token: stored}, renewer: &fakeRenewer{next: next}, clock: newFakeClock(time.Unix(1_800_000_000, 0)), logs: &bytes.Buffer{}}
	f.g = NewRelayGrants(RelayGrantOptions{
		File: f.file, Renewer: f.renewer, EngineID: grantEngine, Agent: "bot", Now: f.clock.now,
		Log: slog.New(slog.NewTextHandler(f.logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
		// The renewal lands at exactly half the grant's life, and a
		// RATE_LIMITED wait gets the full jitter.
		Jitter: func() float64 { return 1 },
	})
	return f
}

// problemsOf is the relay's status problems for the grant's database.
func (f grantsFixture) problemsOf(t *testing.T) ([]guidance.Problem, *guidance.RelayStatus) {
	t.Helper()
	ps := guidance.Problems{Cmds: guidance.NewCommands("bot", "", "/etc/basalt/engine.json", "linux", guidance.ServiceManager{
		StartCommand: func(string) string { return "basalt start" }, RestartArgs: func(string) []string { return []string{"restart"} },
	})}
	r := f.g.For(grantHost, grantPort)
	st := r.Status()
	r.AddProblem(&ps)
	list, err := ps.Sorted()
	require.NoError(t, err)
	return list, st
}

func codes(ps []guidance.Problem) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.Code)
	}
	return out
}

// The grant that came with the collected address is stored only when it
// is this engine's and names exactly that host and port.
func TestAdoptStoresOnlyAGrantForThisEngineAndAddress(t *testing.T) {
	t.Parallel()
	f := newGrantsFixture(t, "", nil)
	now := f.clock.now()
	for name, token := range map[string]string{
		"another engine": grantTokenFor(t, "BBBBBBBBBBBBBBBBBBBBBB", grantHost, grantPort, now),
		"another host":   grantTokenFor(t, grantEngine, "aws-0-us-east-1.pooler.supabase.com", grantPort, now),
		"another port":   grantTokenFor(t, grantEngine, grantHost, 5432, now),
		"another agent":  grantForAgent(t, "other_bot", now),
		"not a grant":    "eyJhbGciOiJub25lIn0.e30.",
	} {
		require.ErrorIs(t, f.g.Adopt(token, grantAddr), ErrGrantNotOurs, name)
		require.Zero(t, f.file.saves, name)
	}
	good := grantToken(t, now)
	upper := grantAddr
	upper.Host = strings.ToUpper(grantHost)
	require.NoError(t, f.g.Adopt(good, upper), "the host compares in canonical form")
	require.Equal(t, good, f.file.token)
	require.Equal(t, good, f.g.Token(context.Background()))

	other := setupcode.Address{Host: "db.abcdefghijklmnopqrst.supabase.co", Port: 5432}
	require.NoError(t, f.g.DropFor(other))
	require.Equal(t, good, f.file.token, "a direct path to another database keeps the grant")
	require.NoError(t, f.g.DropFor(grantAddr))
	require.Empty(t, f.file.token, "the direct path to the grant's database forgets it")
	require.Empty(t, f.g.Token(context.Background()))
}

// A stored grant for another engine (the key file was made anew) is never
// used.
func TestStoredGrantForAnotherEngineIsIgnored(t *testing.T) {
	t.Parallel()
	f := newGrantsFixture(t, grantTokenFor(t, "BBBBBBBBBBBBBBBBBBBBBB", grantHost, grantPort, time.Unix(1_800_000_000, 0)), nil)
	require.Empty(t, f.g.Token(context.Background()))
	require.Nil(t, f.g.For(grantHost, grantPort).Status())
}

// Renewal waits for half the grant's life, then sends the current grant
// and stores the new one.
func TestGrantRenewsAtHalfLife(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	old := grantToken(t, issued)
	var next string
	f := newGrantsFixture(t, old, func(string) (string, error) { return next, nil })
	next = grantToken(t, issued.Add(12*time.Hour))

	f.clock.add(12*time.Hour - time.Second)
	wait := f.g.Step(context.Background())
	require.Zero(t, f.renewer.count(), "not before half its life")
	require.Equal(t, time.Second, wait, "the loop wakes at half its life")

	f.clock.add(time.Second)
	f.g.Step(context.Background())
	require.Equal(t, []string{old}, f.renewer.calls, "the current grant is sent")
	require.Equal(t, next, f.file.token, "the new grant is stored")
	require.Equal(t, next, f.g.Token(context.Background()))

	f.g.Step(context.Background())
	require.Equal(t, 1, f.renewer.count(), "the new grant is not due")
}

// A 10-minute grant, as the connect service signs it, is renewed every 5
// minutes, so a new connection always opens with at least half a grant's
// life left and the engine keeps working across many expiries. Once the
// access is revoked the renewal is refused, nothing renews the grant again,
// and the grant it holds runs out within 10 minutes of the revoke: the
// relay closes its connections then, with no revoke push needed.
func TestTenMinuteGrantsRenewAcrossExpiriesAndRunOutAfterARevoke(t *testing.T) {
	t.Parallel()
	start := time.Unix(1_800_000_000, 0)
	tenMinutes := func(issued time.Time) string {
		c := relaygranttest.For(grantEngine, grantHost, grantPort)
		require.Equal(t, int64(600), c.Exp-c.Iat, "a test grant lives 10 minutes, as the connect service signs it")
		c.Iat, c.Exp = issued.Unix(), issued.Unix()+600
		return relaygranttest.Token(t, c)
	}
	var f grantsFixture
	revoked := false
	f = newGrantsFixture(t, tenMinutes(start), func(string) (string, error) {
		if revoked {
			return "", ErrGrantRevoked
		}
		return tenMinutes(f.clock.now()), nil
	})
	ctx := context.Background()
	for i := range 6 { // half an hour: three grant lives
		wait := f.g.Step(ctx)
		require.LessOrEqual(t, wait, time.Minute)
		f.clock.add(5 * time.Minute)
		f.g.Step(ctx)
		require.Equal(t, i+1, f.renewer.count(), "renewed at half its life")
		gr, err := relaygrant.Parse(f.g.Token(ctx))
		require.NoError(t, err)
		require.Equal(t, f.clock.now().Add(10*time.Minute).Unix(), gr.ExpiresAt.Unix(), "a dial now gets a full grant")
		ps, st := f.problemsOf(t)
		require.Empty(t, ps)
		require.Equal(t, RelayConnected, st.State)
	}

	revokedAt := f.clock.now()
	revoked = true
	f.clock.add(5 * time.Minute)
	f.g.Step(ctx)
	ps, _ := f.problemsOf(t)
	require.Equal(t, []string{ProblemRelayGrantRevoked}, codes(ps), "the refusal shows at the next renewal")
	calls := f.renewer.count()
	f.clock.add(30 * time.Minute)
	f.g.Step(ctx)
	require.Equal(t, calls, f.renewer.count(), "a refused renewal is not asked again")
	gr, err := relaygrant.Parse(f.g.Token(ctx))
	require.NoError(t, err)
	require.LessOrEqual(t, gr.ExpiresAt.Sub(revokedAt), 10*time.Minute, "the grant it holds ran out within 10 minutes of the revoke")
}

// A renewal that comes back for another access id is not stored: a grant
// never moves to another database access, and the old grant stays.
func TestRenewalForAnotherAccessIsRefused(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	old := grantToken(t, issued)
	c := relaygranttest.For(grantEngine, grantHost, grantPort)
	c.Iat, c.Exp = issued.Add(12*time.Hour).Unix(), issued.Add(36*time.Hour).Unix()
	c.AccessID = "acc1AAAAAAAAAAAAAAAAAA"
	next := relaygranttest.Token(t, c)
	f := newGrantsFixture(t, old, func(string) (string, error) { return next, nil })

	f.clock.add(12 * time.Hour)
	f.g.Step(context.Background())
	require.Equal(t, 1, f.renewer.count())
	require.Equal(t, old, f.file.token, "the grant for another access is not stored")
	require.Equal(t, old, f.g.Token(context.Background()))
}

// The loop sleeps at most a minute, so a pause (whose timers fire late) is
// noticed soon after; a new connection after a pause renews first.
func TestGrantRenewsBeforeDialingAfterAPause(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	var next string
	f := newGrantsFixture(t, grantToken(t, issued), func(string) (string, error) { return next, nil })
	next = grantToken(t, issued.Add(20*time.Hour))
	require.Equal(t, grantRecheck, f.g.Step(context.Background()), "the loop looks again within a minute")

	f.clock.add(20 * time.Hour) // the computer was paused
	require.Equal(t, next, f.g.Token(context.Background()), "the dial gets the renewed grant")
	require.Equal(t, 1, f.renewer.count())
}

// A grant that expired up to 7 days ago still renews; older, the engine
// does not ask and the person approves again.
func TestGrantRenewalWindow(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	var next string
	f := newGrantsFixture(t, grantToken(t, issued), func(string) (string, error) { return next, nil })
	f.clock.set(issued.Add(24*time.Hour + 7*24*time.Hour - time.Minute))
	next = grantToken(t, f.clock.now())
	f.g.Step(context.Background())
	require.Equal(t, next, f.file.token, "6 days and 23 hours after expiry it renews")

	f = newGrantsFixture(t, grantToken(t, issued), func(string) (string, error) { return next, nil })
	f.clock.set(issued.Add(24*time.Hour + 7*24*time.Hour + time.Minute))
	f.g.Step(context.Background())
	require.Zero(t, f.renewer.count(), "past the window the service is not asked")
	ps, st := f.problemsOf(t)
	require.Equal(t, []string{ProblemRelayGrantRevoked}, codes(ps))
	require.Equal(t, RelayUnreachable, st.State)
	require.Contains(t, ps[0].PersonMessage, "more than 7 days")
}

// A service that does not answer leaves the grant in place and is tried
// again with a growing wait; the grant then runs out and status says the
// service could not renew it.
func TestGrantRenewalBacksOffWhileTheServiceIsDown(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	old := grantToken(t, issued)
	down := errors.New("connect: unavailable")
	f := newGrantsFixture(t, old, func(string) (string, error) { return "", down })
	f.clock.add(12 * time.Hour)
	f.g.Step(context.Background())
	require.Equal(t, 1, f.renewer.count())
	require.Equal(t, old, f.g.Token(context.Background()), "the grant is kept, and a dial does not ask again during the backoff")
	require.Equal(t, 1, f.renewer.count())

	f.clock.add(grantBackoffMin - time.Second)
	f.g.Step(context.Background())
	require.Equal(t, 1, f.renewer.count(), "not before the backoff")
	f.clock.add(time.Second)
	f.g.Step(context.Background())
	require.Equal(t, 2, f.renewer.count())
	f.clock.add(grantBackoffMin)
	f.g.Step(context.Background())
	require.Equal(t, 2, f.renewer.count(), "the second wait is twice the first")
	f.clock.add(grantBackoffMin)
	f.g.Step(context.Background())
	require.Equal(t, 3, f.renewer.count())

	ps, st := f.problemsOf(t)
	require.Empty(t, ps, "the grant still runs")
	require.Equal(t, RelayConnected, st.State)
	require.Equal(t, "US", st.Region)

	f.clock.set(issued.Add(24 * time.Hour))
	ps, st = f.problemsOf(t)
	require.Equal(t, []string{ProblemDatabaseUnreachable}, codes(ps))
	require.Contains(t, ps[0].Message, "could not renew")
	require.Equal(t, RelayUnreachable, st.State)
}

// Each renewal refusal is its own problem with its next steps, and stops
// renewal until a new grant is stored.
func TestGrantRefusalsAreProblems(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	for _, tc := range []struct {
		err    error
		code   string
		person string
	}{
		{ErrGrantRevoked, ProblemRelayGrantRevoked, "turned off"},
		{ErrAccountDeleted, ProblemRelayGrantRevoked, "account was deleted"},
		{ErrGrantPlan, ProblemRelayPlanLimit, "alpha limits"},
		{ErrGrantTooOld, ProblemRelayGrantRevoked, "more than 7 days"},
		{ErrGrantInvalid, ProblemRelayGrantRevoked, "no longer accepts its grant"},
	} {
		f := newGrantsFixture(t, grantToken(t, issued), func(string) (string, error) { return "", tc.err })
		f.clock.add(12 * time.Hour)
		f.g.Step(context.Background())
		ps, st := f.problemsOf(t)
		require.Equal(t, []string{tc.code}, codes(ps), tc.err)
		require.Contains(t, ps[0].PersonMessage, tc.person)
		require.NotEmpty(t, ps[0].NextSteps)
		require.Equal(t, RelayUnreachable, st.State)

		f.clock.add(time.Hour)
		f.g.Step(context.Background())
		require.Equal(t, 1, f.renewer.count(), "a refusal stops renewing")

		require.NoError(t, f.g.Adopt(grantToken(t, f.clock.now()), grantAddr))
		ps, _ = f.problemsOf(t)
		require.Empty(t, ps, "a new approval clears it")
	}
}

// What the relay said on the last dial decides status: the daily cap until
// the next UTC day, any other failure DATABASE_UNREACHABLE, a dial that
// reached READY nothing.
func TestRelayOutcomesInStatus(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	f := newGrantsFixture(t, grantToken(t, issued), nil)
	ps, st := f.problemsOf(t)
	require.Empty(t, ps)
	require.Equal(t, &guidance.RelayStatus{State: RelayConnected, Region: "US", GrantExpiresAt: issued.Add(24 * time.Hour).UTC().Format(time.RFC3339)}, st)

	f.g.Observe(RelayOutcome{Close: RelayCloseByteLimit})
	ps, st = f.problemsOf(t)
	require.Equal(t, []string{ProblemRelayByteLimit}, codes(ps))
	reset := nextUTCDay(f.clock.now()).Format(time.RFC3339)
	require.Contains(t, ps[0].Message, "1 GiB")
	require.Contains(t, ps[0].Message, reset)
	require.Equal(t, RelayUnreachable, st.State)
	f.clock.set(nextUTCDay(f.clock.now()))
	ps, _ = f.problemsOf(t)
	require.Empty(t, ps, "the cap resets with the UTC day")

	f.g.Observe(RelayOutcome{Close: RelayCloseUnreachable, Address: "203.0.113.7:5432"})
	ps, st = f.problemsOf(t)
	require.Equal(t, []string{ProblemRelayDatabaseUnreachable}, codes(ps), "the relay answers; the database does not")
	require.Contains(t, ps[0].Message, "203.0.113.7:5432")
	require.Contains(t, ps[0].Message, "30 minutes")
	require.Contains(t, ps[0].PersonMessage, "203.0.113.7:5432")
	require.Equal(t, RelayUnreachable, st.State)
	f.g.Observe(RelayOutcome{Close: "ADDRESS_REFUSED", Reach: ReasonAddressRefused})
	ps, _ = f.problemsOf(t)
	require.Equal(t, []string{ProblemAddressInvalid}, codes(ps), "a host the relay refuses is a refused address, not an internal error")
	f.g.Observe(RelayOutcome{Close: RelayCloseUnreachable})
	ps, _ = f.problemsOf(t)
	require.Equal(t, []string{ProblemRelayDatabaseUnreachable}, codes(ps), "no address given")
	require.Contains(t, ps[0].Message, "banned the relay's address after")
	require.NotContains(t, ps[0].Message, "database at ")

	for name, says := range map[string]string{
		"":                    "does not answer",
		RelayCloseRateLimited: "too many attempts",
		"GRANT_INVALID":       "GRANT_INVALID",
	} {
		f.g.Observe(RelayOutcome{Close: name})
		ps, _ = f.problemsOf(t)
		require.Equal(t, []string{ProblemDatabaseUnreachable}, codes(ps), name)
		require.Contains(t, ps[0].Message, says, name)
	}
	f.g.Observe(RelayOutcome{Connected: true})
	ps, _ = f.problemsOf(t)
	require.Empty(t, ps)
	require.Nil(t, f.g.For("db.abcdefghijklmnopqrst.supabase.co", 5432).Status(), "another agent's database has no relay")
}

// Neither the grant nor the database host it names reaches the log, on
// any path: store, renewal, refusal, a bad renewal answer.
func TestGrantsNeverLogTheGrantOrTheHost(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	answers := []func() (string, error){
		func() (string, error) { return "", errors.New("connect: unavailable") },
		func() (string, error) {
			return grantTokenFor(t, grantEngine, "aws-0-us-east-1.pooler.supabase.com", grantPort, issued), nil
		},
		func() (string, error) { return grantToken(t, issued.Add(13*time.Hour)), nil },
		func() (string, error) { return "", ErrGrantRevoked },
	}
	i := 0
	f := newGrantsFixture(t, grantTokenFor(t, "BBBBBBBBBBBBBBBBBBBBBB", grantHost, grantPort, issued), func(string) (string, error) {
		a := answers[min(i, len(answers)-1)]
		i++
		return a()
	})
	first := grantToken(t, issued)
	require.NoError(t, f.g.Adopt(first, grantAddr))
	for range 6 {
		f.clock.add(13 * time.Hour)
		f.g.Step(context.Background())
	}
	require.GreaterOrEqual(t, f.renewer.count(), 4)
	logs := f.logs.String()
	require.NotEmpty(t, logs)
	require.NotContains(t, logs, grantHost)
	require.NotContains(t, logs, "pooler.supabase.com")
	require.NotContains(t, logs, "eyJ", "no JWT")
}

// At collect, the grant that came with the SET_UP address is stored on
// either path: when the network is no longer web-only the engine connects
// directly and keeps the grant, which carries no connection, and a collect
// with no grant forgets the one for that address.
func TestCollectKeepsTheGrantOnEitherPath(t *testing.T) {
	t.Parallel()
	c := &clock{now: fixtureMade.Add(time.Minute)}
	f := newGrantsFixture(t, "", nil)
	token := grantToken(t, c.Now())
	s := fixtureSetup()
	s.Network = setupcode.NetworkWebOnly
	webOnly := true
	col := &fakeCollector{addr: grantAddr, relayGrant: token}
	p, err := New(Options{
		Agent: "lead_bot", Setup: s, Collector: col, Prober: &fakeProber{err: &ReachError{Reason: ReasonWebOnlyNetwork}},
		Files: &fakeFiles{setup: &s, secret: "the-real-password"}, Changed: func() {}, Log: slog.New(slog.DiscardHandler), Now: c.Now,
		Path:   &PathChooser{Check: func(context.Context, string) bool { return webOnly }, Now: c.Now},
		Grants: f.g,
	})
	require.NoError(t, err)
	p.Step(context.Background())
	require.Equal(t, token, f.file.token, "stored on the relay path")

	col.relayGrant = grantTokenFor(t, grantEngine, grantHost, 5432, c.Now())
	c.advance(time.Minute)
	p.Step(context.Background())
	require.Equal(t, token, f.file.token, "a grant for another port is not stored")

	require.True(t, f.g.Matches(grantAddr.Host, grantAddr.Port))

	webOnly = false
	col.relayGrant = token
	c.advance(pathMemo)
	p.Step(context.Background())
	require.Equal(t, token, f.file.token, "kept on the direct path")
	require.False(t, f.g.Matches(grantAddr.Host, grantAddr.Port), "it carries no connection")
	require.True(t, f.g.DirectPath())

	col.relayGrant = ""
	c.advance(pathMemo)
	p.Step(context.Background())
	require.Empty(t, f.file.token, "a collect with no grant forgets the one for this address")
}

// A NO to the collected database forgets its relay grant with its address.
func TestRefusedDatabaseForgetsTheGrant(t *testing.T) {
	t.Parallel()
	c := &clock{now: fixtureMade.Add(time.Minute)}
	f := newGrantsFixture(t, "", nil)
	token := grantToken(t, c.Now())
	s := fixtureSetup()
	s.Network = setupcode.NetworkWebOnly
	p, err := New(Options{
		Agent: "lead_bot", Setup: s, Collector: &fakeCollector{addr: grantAddr, relayGrant: token}, Prober: &fakeProber{},
		Files: &fakeFiles{setup: &s, secret: "the-real-password"}, Changed: func() {}, Log: slog.New(slog.DiscardHandler), Now: c.Now,
		Path:   &PathChooser{Check: func(context.Context, string) bool { return true }, Now: c.Now},
		Grants: f.g,
	})
	require.NoError(t, err)
	p.Step(context.Background())
	require.Equal(t, PhaseConfirm, p.State().Phase)
	require.Equal(t, token, f.file.token)
	_, err = p.Confirm(context.Background(), s.SetupID, grantAddr, false)
	require.NoError(t, err)
	require.Empty(t, f.file.token)
}

// A renewal that changes the open-connection limit has the engine build the
// agent anew, since its pool was sized for the old limit; one that keeps it
// does not.
func TestRenewalThatChangesTheLimitRebuildsTheAgent(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	for name, tc := range map[string]struct {
		limit   int
		rebuilt bool
	}{"lowered": {2, true}, "raised": {5, true}, "same": {3, false}} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var next string
			f := newGrantsFixture(t, grantToken(t, issued), func(string) (string, error) { return next, nil })
			c := relaygranttest.For(grantEngine, grantHost, grantPort)
			c.Iat, c.Exp = issued.Add(12*time.Hour).Unix(), issued.Add(36*time.Hour).Unix()
			c.Limits.OpenConnections = tc.limit
			next = relaygranttest.Token(t, c)
			called := make(chan struct{}, 1)
			f.g.OnRebuild(func() { called <- struct{}{} })
			f.clock.add(12 * time.Hour)
			f.g.Step(context.Background())
			require.Equal(t, next, f.file.token)
			select {
			case <-called:
				require.True(t, tc.rebuilt)
			case <-time.After(200 * time.Millisecond):
				require.False(t, tc.rebuilt)
			}
		})
	}
}

func grantForAgent(t *testing.T, agent string, issued time.Time) string {
	t.Helper()
	c := relaygranttest.For(grantEngine, grantHost, grantPort)
	c.Iat, c.Exp = issued.Unix(), issued.Add(24*time.Hour).Unix()
	c.Agent = agent
	return relaygranttest.Token(t, c)
}

// A stored grant for another agent is not used, and a renewal that comes
// back for another agent is not stored: the old grant stays.
func TestGrantIsForTheAgentItIsStoredFor(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	f := newGrantsFixture(t, grantForAgent(t, "other_bot", issued), nil)
	require.Empty(t, f.g.Token(context.Background()), "a stored grant for another agent is ignored")

	old := grantToken(t, issued)
	f = newGrantsFixture(t, old, func(string) (string, error) { return grantForAgent(t, "other_bot", issued.Add(12*time.Hour)), nil })
	f.clock.add(12 * time.Hour)
	f.g.Step(context.Background())
	require.Equal(t, old, f.file.token, "a renewal for another agent is not stored")
}

// A renewal names no database (the access is the grant's accessId): a
// grant just adopted with its collected address, before any credential is
// read, renews with only the grant it holds.
func TestGrantRenewalNamesNoDatabase(t *testing.T) {
	t.Parallel()
	f := newGrantsFixture(t, "", nil)
	adopted := grantToken(t, f.clock.now())
	next := grantToken(t, f.clock.now().Add(12*time.Hour))
	f.renewer.next = func(string) (string, error) { return next, nil }
	require.NoError(t, f.g.Adopt(adopted, grantAddr))
	f.clock.add(12 * time.Hour)
	f.g.Step(context.Background())
	require.Equal(t, []string{adopted}, f.renewer.calls, "the renewal sends the grant it holds and nothing else")
	require.Equal(t, next, f.file.token)
}

// A renewal the account service could not answer (the code unavailable)
// keeps the grant and is tried again with backoff: it is never a refusal.
func TestGrantRenewalWithTheAccountServiceDownKeepsTheGrant(t *testing.T) {
	t.Parallel()
	issued := time.Unix(1_800_000_000, 0)
	old := grantToken(t, issued)
	f := newGrantsFixture(t, old, func(string) (string, error) { return "", ErrUnavailable })
	f.clock.add(12 * time.Hour)
	f.g.Step(context.Background())
	require.Equal(t, old, f.g.Token(context.Background()))
	ps, st := f.problemsOf(t)
	require.Empty(t, ps)
	require.Equal(t, RelayConnected, st.State)
	f.clock.add(grantBackoffMin)
	f.g.Step(context.Background())
	require.Equal(t, 2, f.renewer.count(), "asked again after the backoff")
}
