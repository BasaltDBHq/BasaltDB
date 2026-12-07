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

// linkService records the LinkAccess requests and answers grant and err.
type linkService struct {
	SetupService
	got   []connecthandoff.LinkRequest
	grant string
	err   error
}

func (s *linkService) LinkAccess(_ context.Context, req connecthandoff.LinkRequest) (string, error) {
	s.got = append(s.got, req)
	return s.grant, s.err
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
	svc.grant = "the.direct.grant"
	grant, err := c.Link(context.Background(), fixtureID, fixtureFingerprint,
		setupcode.Address{Host: "AWS-0-EU-CENTRAL-1.pooler.supabase.com", Port: 5432, Database: "postgres", Tenant: "ABCDEFGHIJKLMNOPQRST"})
	require.NoError(t, err)
	require.Equal(t, "the.direct.grant", grant, "the answer's grant is returned as it came")
	require.Equal(t, "basalt-connect-link.1\n", string(signer.context))
	require.Equal(t, strings.Join([]string{
		"basalt-connect-link.1", "connect.basaltvault.app", "01a1f78c-52b8-7c3a-9f00-0000000000e1", "734b aaea 804e 1065 4148",
		"2026-11-20T06:12:00Z", "aws-0-eu-central-1.pooler.supabase.com", "5432", "postgres", "abcdefghijklmnopqrst",
	}, "\n"), string(signer.context)+string(signer.body))
	require.Len(t, svc.got, 1)
	require.Equal(t, setupcode.Address{Host: "aws-0-eu-central-1.pooler.supabase.com", Port: 5432, Database: "postgres", Tenant: "abcdefghijklmnopqrst"}, svc.got[0].Address)
	require.Equal(t, "2026-11-20T06:12:00Z", svc.got[0].Time)
	require.Equal(t, fixtureID, svc.got[0].SetupID)

	_, err = c.Link(context.Background(), fixtureID, fixtureFingerprint, setupcode.Address{Host: "db.example.com", Port: 6543, Database: "app"})
	require.NoError(t, err)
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

// fakeLinkClient answers every call with its answer, and records them. It
// also keeps the grants the linker takes (DirectGrants), refusing them with
// adoptErr.
type fakeLinkClient struct {
	collected  Collected
	collectErr error
	linkGrant  string
	linkErr    error
	adoptErr   error
	collects   []string
	links      []setupcode.Address
	adopted    []adoptedGrant
	superseded []setupcode.Address
}

// adoptedGrant is one AdoptDirect call.
type adoptedGrant struct {
	agent, token string
	address      setupcode.Address
}

func (c *fakeLinkClient) Collect(_ context.Context, id, _ string) (Collected, error) {
	c.collects = append(c.collects, id)
	return c.collected, c.collectErr
}

func (c *fakeLinkClient) Link(_ context.Context, _, _ string, a setupcode.Address) (string, error) {
	c.links = append(c.links, a)
	return c.linkGrant, c.linkErr
}

func (c *fakeLinkClient) Supersede(_ string, a setupcode.Address) error {
	c.superseded = append(c.superseded, a)
	return nil
}

func (c *fakeLinkClient) AdoptDirect(agent, token string, a setupcode.Address) error {
	c.adopted = append(c.adopted, adoptedGrant{agent: agent, token: token, address: a})
	return c.adoptErr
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
	return NewLinker(LinkerOptions{Files: files, Client: c, Grants: c, Log: slog.New(slog.DiscardHandler), Now: now.Now})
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
// sends the confirmed address), until an answer carries the access's grant
// the engine takes: an accepted call without one (the account service has
// not made the access active yet) keeps calling. It then deletes the link
// and calls no more.
func TestLinkerSendsTheConfirmedAddress(t *testing.T) {
	t.Parallel()
	confirmed := setupcode.Address{Host: "db.example.com", Port: 5432, Database: "app"}
	files := &fakeLinkFiles{agents: []config.Agent{{Name: "lead_bot", Link: addressLink()}}}
	c := &fakeLinkClient{linkErr: ErrNotHeld}
	now := &clock{now: linkMade.Add(time.Minute)}
	l := newLinkerAt(files, c, now)
	l.Step(context.Background())
	require.Equal(t, []setupcode.Address{confirmed}, c.links)
	require.NotNil(t, files.link("lead_bot"), "HANDOFF_UNKNOWN keeps trying")
	require.Empty(t, problemsOf(l, "lead_bot"))

	c.linkErr = nil
	l.Step(context.Background())
	require.NotNil(t, files.link("lead_bot"), "accepted with no grant yet: the engine asks again")
	require.Empty(t, c.adopted)
	require.Equal(t, []setupcode.Address{confirmed}, c.superseded, "the new access is linked: the old access's relay grant is forgotten")
	l.Step(context.Background())
	require.Len(t, c.links, 2, "an accepted link is asked again only after acceptedEvery")

	now.advance(acceptedEvery)
	c.linkGrant, c.adoptErr = "a.grant.refused", ErrGrantNotOurs
	l.Step(context.Background())
	require.NotNil(t, files.link("lead_bot"), "a grant the engine refuses: it asks again")

	now.advance(acceptedEvery)
	c.linkGrant, c.adoptErr = "a.direct.grant", nil
	l.Step(context.Background())
	require.Nil(t, files.link("lead_bot"), "a link whose grant was taken is deleted")
	require.Equal(t, adoptedGrant{agent: "lead_bot", token: "a.direct.grant", address: confirmed}, c.adopted[len(c.adopted)-1])
	l.Step(context.Background())
	require.Len(t, c.links, 4, "no call once the link is gone")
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
// code's own target comes with the access's grant; a PREVIEW hold, a hold
// of another address, or the SET_UP hold without a grant yet, does not
// count. A link the finisher writes after the hold was collected is
// deleted without a call; a link for a hold not yet collected is collected
// the same way.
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
	c.collected = Collected{Address: setupcode.Address{Host: "db.example.com", Port: 5432, Database: "other"}, Phase: HoldSetUp, RelayGrant: "a.direct.grant"}
	l.Step(context.Background())
	c.collected = Collected{Address: setupcode.Address{Host: "DB.EXAMPLE.COM", Port: 5432, Database: "shop"}, Phase: HoldSetUp}
	l.Step(context.Background())
	require.Empty(t, c.adopted, "no grant from a hold of another address, and none yet from the target's")
	require.Equal(t, []setupcode.Address{linkTarget}, c.superseded, "only the target's own SET_UP hold links the new access")
	now.advance(acceptedEvery)
	c.collected.RelayGrant = "a.direct.grant"
	l.Step(context.Background())
	require.Len(t, c.collects, 6)
	require.Equal(t, []adoptedGrant{{agent: "lead_bot", token: "a.direct.grant", address: linkTarget}}, c.adopted)
	l.Step(context.Background())
	require.Len(t, c.collects, 6, "a hold collected with its grant is not collected again")

	// The setup finished: the finisher keeps it as a link; it is done.
	files.agents[0].Setup, files.agents[0].Link = nil, TargetLink(s)
	l.Step(context.Background())
	require.Nil(t, files.link("lead_bot"))
	require.Len(t, c.collects, 6)

	// A link whose hold this run has not collected (a restart).
	l = newLinkerAt(files, c, now)
	files.agents[0].Link = TargetLink(s)
	l.Step(context.Background())
	require.Len(t, c.collects, 7)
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

// An answer that carries a grant the engine refuses (a relay access's own
// SET_UP hold carries its relay grant) forgets no relay grant: only a link
// answered with no grant at all is a new access's. It still waits
// acceptedEvery before the next call.
func TestLinkerKeepsTheRelayGrantOfItsOwnSetup(t *testing.T) {
	t.Parallel()
	s := targetSetup(t)
	files := &fakeLinkFiles{agents: []config.Agent{{Name: "lead_bot", Setup: &s}}}
	c := &fakeLinkClient{collected: Collected{Address: linkTarget, Phase: HoldSetUp, RelayGrant: "a.relay.grant"}, adoptErr: ErrGrantNotOurs}
	now := &clock{now: linkMade.Add(time.Minute)}
	l := newLinkerAt(files, c, now)
	l.Step(context.Background())
	l.Step(context.Background())
	require.Len(t, c.collects, 1)
	require.Empty(t, c.superseded)
	now.advance(acceptedEvery)
	l.Step(context.Background())
	require.Len(t, c.collects, 2)
	require.Empty(t, c.superseded)
}
