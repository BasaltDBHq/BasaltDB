package handoff

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/channel"
	"github.com/basaltdbhq/basaltdb/internal/core/connecthandoff"
	"github.com/basaltdbhq/basaltdb/internal/core/guardmodel"
	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
)

// recordingSigner records what it signs: ECDSA signatures are randomized,
// so the test vector is checked on the signed bytes.
type recordingSigner struct {
	context channel.SigningContext
	body    []byte
}

func (s *recordingSigner) Sign(c channel.SigningContext, body []byte) ([]byte, error) {
	s.context, s.body = c, body
	return make([]byte, 64), nil
}

func (s *recordingSigner) PublicKeySPKI() []byte { return []byte("spki") }

// linkService records the LinkAccess requests and answers err.
type linkService struct {
	SetupService
	got []connecthandoff.LinkRequest
	err error
}

func (s *linkService) LinkAccess(_ context.Context, req connecthandoff.LinkRequest) error {
	s.got = append(s.got, req)
	return s.err
}

// The contract's test vector (CONTRACT.md, Accounts on the connect
// service, The engine's signed link), through the engine's own signing
// path: the collect context's lines, then the canonical address. A host
// and tenant in capitals are signed and sent in lowercase; an absent
// tenant is an empty last line.
func TestLinkSignsTheContractVector(t *testing.T) {
	t.Parallel()
	signer, svc := &recordingSigner{}, &linkService{}
	at := time.Date(2026, 11, 20, 6, 12, 0, 0, time.UTC)
	c := NewClient(svc, signer, func() time.Time { return at })
	err := c.Link(context.Background(), fixtureID, fixtureFingerprint,
		setupcode.Address{Host: "AWS-0-EU-CENTRAL-1.pooler.supabase.com", Port: 5432, Database: "postgres", Tenant: "ABCDEFGHIJKLMNOPQRST"})
	require.NoError(t, err)
	require.Equal(t, "basalt-connect-link.1\n", string(signer.context))
	require.Equal(t, strings.Join([]string{
		"basalt-connect-link.1", "connect.basaltvault.app", "01a1f78c-52b8-7c3a-9f00-0000000000e1", "734b aaea 804e 1065 4148",
		"2026-11-20T06:12:00Z", "aws-0-eu-central-1.pooler.supabase.com", "5432", "postgres", "abcdefghijklmnopqrst",
	}, "\n"), string(signer.context)+string(signer.body))
	require.Len(t, svc.got, 1)
	require.Equal(t, setupcode.Address{Host: "aws-0-eu-central-1.pooler.supabase.com", Port: 5432, Database: "postgres", Tenant: "abcdefghijklmnopqrst"}, svc.got[0].Address)
	require.Equal(t, "2026-11-20T06:12:00Z", svc.got[0].Time)
	require.Equal(t, fixtureID, svc.got[0].SetupID)

	require.NoError(t, c.Link(context.Background(), fixtureID, fixtureFingerprint, setupcode.Address{Host: "db.example.com", Port: 6543, Database: "app"}))
	require.True(t, strings.HasSuffix(string(signer.body), "\ndb.example.com\n6543\napp\n"), "an absent tenant is an empty last line")
}

// The person's Yes keeps the setup as the agent's link, with the address
// the person confirmed in its canonical form, in the same write that clears
// awaitingAddress. A No keeps none, and so does an engine that signs no
// links (person-operated).
func TestConfirmKeepsTheLink(t *testing.T) {
	t.Parallel()
	h := confirmableAt(t, setupcode.Address{Host: "DB.Example.com", Port: 5432, Database: "app"})
	h.p.o.Link = true
	_, err := h.p.Confirm(context.Background(), fixtureID, h.col.addr, true)
	require.NoError(t, err)
	require.Equal(t, []string{"lock", "read secret", "write credential", "remove secret", "confirm setup", "unlock"}, h.files.ops)
	require.Equal(t, &config.Link{
		SetupID: fixtureID, ExpiresAt: "2026-11-20T06:12:11Z", Fingerprint: fixtureFingerprint,
		Address: &config.LinkAddress{Host: "db.example.com", Port: 5432, Database: "app"},
	}, h.files.link)

	h = confirmable(t)
	h.p.o.Link = true
	_, err = h.p.Confirm(context.Background(), fixtureID, db, false)
	require.NoError(t, err)
	require.Nil(t, h.files.link, "a No keeps no link")

	h = confirmable(t)
	_, err = h.p.Confirm(context.Background(), fixtureID, db, true)
	require.NoError(t, err)
	require.Nil(t, h.files.link, "an engine that signs no links keeps none")
}

func confirmableAt(t *testing.T, a setupcode.Address) harness {
	t.Helper()
	h := newHarness(t)
	h.col.err, h.col.addr = nil, a
	h.p.Step(context.Background())
	require.Equal(t, PhaseConfirm, h.p.State().Phase)
	return h
}

// A WEB_ONLY code's collect is its signed call: it keeps no link.
func TestConfirmedLinkOnlyForADirectAccess(t *testing.T) {
	t.Parallel()
	s := fixtureSetup()
	require.NotNil(t, confirmedLink(s, db))
	p, err := setupcode.Decode(s.Code)
	require.NoError(t, err)
	web := p
	web.Network = setupcode.NetworkWebOnly
	s.Code, err = setupcode.Encode(web)
	require.NoError(t, err)
	require.Nil(t, confirmedLink(s, db))
}

// fakeLinkFiles are engine.json's agents in memory.
type fakeLinkFiles struct {
	mu      sync.Mutex
	agents  []config.Agent
	dropped []string
}

func (f *fakeLinkFiles) Agents() ([]config.Agent, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := make([]config.Agent, len(f.agents))
	copy(out, f.agents)
	return out, nil
}

func (f *fakeLinkFiles) DropLink(agent, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for i := range f.agents {
		if f.agents[i].Name == agent && f.agents[i].Link != nil && f.agents[i].Link.SetupID == id {
			f.agents[i].Link = nil
			f.dropped = append(f.dropped, id)
		}
	}
	return nil
}

func (f *fakeLinkFiles) link(agent string) *config.Link {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, a := range f.agents {
		if a.Name == agent {
			return a.Link
		}
	}
	return nil
}

// fakeLinkClient answers every call with its answer, and records them.
type fakeLinkClient struct {
	collected  Collected
	collectErr error
	linkErr    error
	collects   []string
	links      []setupcode.Address
}

func (c *fakeLinkClient) Collect(_ context.Context, id, _ string) (Collected, error) {
	c.collects = append(c.collects, id)
	return c.collected, c.collectErr
}

func (c *fakeLinkClient) Link(_ context.Context, _, _ string, a setupcode.Address) error {
	c.links = append(c.links, a)
	return c.linkErr
}

// A target code made by the fixture's engine: setupId ...f1 made at
// linkMade, expiring 10 minutes later.
var (
	linkMade   = time.Date(2026, 12, 6, 10, 0, 0, 0, time.UTC)
	linkTarget = setupcode.Address{Host: "db.example.com", Port: 5432, Database: "shop"}
)

func targetSetup(t *testing.T) config.Setup {
	t.Helper()
	fp, err := setupcode.Decode(fixtureCode)
	require.NoError(t, err)
	id, expires, err := setupcode.NewSetupID(linkMade, nil)
	require.NoError(t, err)
	tg := setupcode.Target(linkTarget)
	p := setupcode.Payload{
		Format: setupcode.Format, SetupID: id, Kind: setupcode.KindAgent, Prefix: "basalt", Target: &tg,
		Guard: setupcode.Guard{From: 1, To: 1}, Build: "0.1.0", ExpiresAt: expires, Engine: fp.Engine,
		Agent: &setupcode.Agent{Name: "lead_bot", StatementTimeoutMs: 30000},
	}
	code, err := setupcode.Encode(p)
	require.NoError(t, err)
	return config.Setup{SetupID: id, Kind: guardmodel.SetupAgent, GuardVersion: 1, ExpiresAt: expires, Code: code, Fingerprint: p.Fingerprint()}
}

func addressLink() *config.Link {
	return &config.Link{
		SetupID: fixtureID, ExpiresAt: linkMade.Add(setupcode.Lifetime).Format(time.RFC3339), Fingerprint: fixtureFingerprint,
		Address: &config.LinkAddress{Host: "db.example.com", Port: 5432, Database: "app"},
	}
}

func newLinkerAt(files *fakeLinkFiles, c *fakeLinkClient, now *clock) *Linker {
	return NewLinker(LinkerOptions{Files: files, Client: c, Log: slog.New(slog.DiscardHandler), Now: now.Now})
}

func problemsOf(l *Linker, agent string) []string {
	ps := guidance.Problems{}
	l.For(agent).AddProblem(&ps)
	list, err := ps.Sorted()
	if err != nil {
		panic(err)
	}
	out := make([]string, 0, len(list))
	for _, p := range list {
		out = append(out, p.Code)
	}
	return out
}

// After the Yes, the link loop sends LinkAccess for the address the link
// keeps, which is not the credential file's (a restart before the call
// sends the confirmed address), until a call is accepted; it then deletes
// the link and calls no more.
func TestLinkerSendsTheConfirmedAddress(t *testing.T) {
	t.Parallel()
	files := &fakeLinkFiles{agents: []config.Agent{{Name: "lead_bot", Link: addressLink()}}}
	c := &fakeLinkClient{linkErr: ErrNotHeld}
	now := &clock{now: linkMade.Add(time.Minute)}
	l := newLinkerAt(files, c, now)
	l.Step(context.Background())
	require.Equal(t, []setupcode.Address{{Host: "db.example.com", Port: 5432, Database: "app"}}, c.links)
	require.NotNil(t, files.link("lead_bot"), "HANDOFF_UNKNOWN keeps trying")
	require.Empty(t, problemsOf(l, "lead_bot"))

	c.linkErr = nil
	l.Step(context.Background())
	require.Nil(t, files.link("lead_bot"), "an accepted link is deleted")
	l.Step(context.Background())
	require.Len(t, c.links, 2, "no call once the link is gone")
	require.Empty(t, c.collects)
}

// CLOCK_SKEW is the status problem CLOCK_SKEW, and the next answer that is
// not clears it. RATE_LIMITED and a service that does not answer are no
// problem: the link stays and the engine tries again. RATE_LIMITED also
// ends the step, so no other agent's call is made.
func TestLinkerRefusals(t *testing.T) {
	t.Parallel()
	other := addressLink()
	other.SetupID = "01a1f78c-52b8-7c3a-9f00-0000000000e2"
	files := &fakeLinkFiles{agents: []config.Agent{{Name: "lead_bot", Link: addressLink()}, {Name: "second", Link: other}}}
	c := &fakeLinkClient{linkErr: ErrClockSkew}
	now := &clock{now: linkMade.Add(time.Minute)}
	l := newLinkerAt(files, c, now)
	l.Step(context.Background())
	require.Equal(t, []string{ProblemClockSkew}, problemsOf(l, "lead_bot"))

	c.linkErr, c.links = &RateLimitedError{After: time.Second}, nil
	l.Step(context.Background())
	require.Len(t, c.links, 1, "RATE_LIMITED makes no further call in the step")
	require.Equal(t, []string{ProblemClockSkew}, problemsOf(l, "lead_bot"), "RATE_LIMITED changes no state")

	c.linkErr, c.links = ErrUnavailable, nil
	l.Step(context.Background())
	require.Len(t, c.links, 2)
	require.Empty(t, problemsOf(l, "lead_bot"))
	require.Empty(t, problemsOf(l, "second"))
	require.NotNil(t, files.link("lead_bot"))
	require.NotNil(t, files.link("second"))

	c.linkErr = errors.New("connection reset")
	l.Step(context.Background())
	require.NotNil(t, files.link("lead_bot"), "a service that did not answer keeps the link")
	require.Empty(t, problemsOf(l, "lead_bot"))
}

// A No keeps no link, and the refused connect-only setup is no work for the
// link loop: it makes no call.
func TestLinkerMakesNoCallAfterANo(t *testing.T) {
	t.Parallel()
	s := fixtureSetup()
	s.AwaitingAddress, s.Refused = false, true
	files := &fakeLinkFiles{agents: []config.Agent{{Name: "lead_bot", Setup: &s}}}
	c := &fakeLinkClient{}
	l := newLinkerAt(files, c, &clock{now: fixtureMade.Add(time.Minute)})
	l.Step(context.Background())
	require.Empty(t, c.collects)
	require.Empty(t, c.links)
}

// A service that does not know LinkAccess ends the link, and so does the
// end of the collect window, with no call.
func TestLinkerEndsALink(t *testing.T) {
	t.Parallel()
	files := &fakeLinkFiles{agents: []config.Agent{{Name: "lead_bot", Link: addressLink()}}}
	c := &fakeLinkClient{linkErr: ErrUnimplemented}
	now := &clock{now: linkMade.Add(time.Minute)}
	l := newLinkerAt(files, c, now)
	l.Step(context.Background())
	require.Nil(t, files.link("lead_bot"))

	files.agents[0].Link = addressLink()
	now.advance(setupcode.CollectWindow)
	c.links = nil
	l.Step(context.Background())
	require.Empty(t, c.links, "no call after the window")
	require.Nil(t, files.link("lead_bot"))
}

// A pending setup with a target is collected until its SET_UP hold of the
// code's own target comes; a PREVIEW hold, or a hold of another address,
// does not count. A link the finisher writes after the hold was collected
// is deleted without a call; a link for a hold not yet collected is
// collected the same way.
func TestLinkerCollectsATargetSetup(t *testing.T) {
	t.Parallel()
	s := targetSetup(t)
	files := &fakeLinkFiles{agents: []config.Agent{{Name: "lead_bot", Setup: &s}}}
	c := &fakeLinkClient{collectErr: ErrNotHeld}
	now := &clock{now: linkMade.Add(time.Minute)}
	l := newLinkerAt(files, c, now)
	l.Step(context.Background())
	require.Equal(t, []string{s.SetupID}, c.collects)

	c.collectErr = nil
	c.collected = Collected{Address: linkTarget, Phase: HoldPreview}
	l.Step(context.Background())
	c.collected = Collected{Address: setupcode.Address{Host: "db.example.com", Port: 5432, Database: "other"}, Phase: HoldSetUp}
	l.Step(context.Background())
	c.collected = Collected{Address: setupcode.Address{Host: "DB.EXAMPLE.COM", Port: 5432, Database: "shop"}, Phase: HoldSetUp}
	l.Step(context.Background())
	require.Len(t, c.collects, 4)
	l.Step(context.Background())
	require.Len(t, c.collects, 4, "a collected hold is not collected again")

	// The setup finished: the finisher keeps it as a link; it is done.
	files.agents[0].Setup, files.agents[0].Link = nil, TargetLink(s)
	l.Step(context.Background())
	require.Nil(t, files.link("lead_bot"))
	require.Len(t, c.collects, 4)

	// A link whose hold this run has not collected (a restart).
	l = newLinkerAt(files, c, now)
	files.agents[0].Link = TargetLink(s)
	l.Step(context.Background())
	require.Len(t, c.collects, 5)
	require.Nil(t, files.link("lead_bot"))
	require.Empty(t, c.links, "a target is never sent to LinkAccess")
}

// TargetLink is kept only for a target code that names an agent and
// carries the engine's key, and never for a certificateChanged setup.
func TestTargetLink(t *testing.T) {
	t.Parallel()
	s := targetSetup(t)
	l := TargetLink(s)
	require.NotNil(t, l)
	require.Equal(t, &config.LinkAddress{Host: "db.example.com", Port: 5432, Database: "shop"}, l.Target)
	require.Nil(t, l.Address)
	cc := s
	cc.CertificateChanged = true
	require.Nil(t, TargetLink(cc))
	require.Nil(t, TargetLink(fixtureSetup()), "a connect-only code links by LinkAccess")
}
