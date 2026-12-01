package app

import (
	"context"
	"encoding/json"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/basaltdbhq/basaltdb/internal/app/setupbackend"
	"github.com/basaltdbhq/basaltdb/internal/handoff/in/handoffmcp"
	statussvc "github.com/basaltdbhq/basaltdb/internal/status"

	"github.com/stretchr/testify/require"

	mcpcontract "github.com/basaltdbhq/basaltdb/api/mcp"
	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/guardmodel"
	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/core/links"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
	"github.com/basaltdbhq/basaltdb/internal/handoff"
	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
	"github.com/basaltdbhq/basaltdb/internal/platform/osservice"
	"github.com/basaltdbhq/basaltdb/internal/platform/postgres/guard"
	"github.com/basaltdbhq/basaltdb/internal/platform/postgres/pgerrors"
	"github.com/basaltdbhq/basaltdb/internal/testkit/stepcatalogtest"
)

// The contract's connect-only fixture (api/mcp/setup/setup-code.fixtures.json,
// "connect-only install of all tables").
const (
	connectOnlyFixture = "basalt-setup.1.PJBdb6JAFIb_y0nvlmlnrKJO4sUUtFXESou2uNmYAQecOjB0gPrR-N837G72XJ3kPDlvnvcbUm1yXgMlFlSibsrpDihgwknaHySo14kHqJ_cczRMMUb4_wgCFhxk0dLTxWvI5nOwoDQilSegEPOKqxosyBpudkC_ITU6B4otqDVQYl8tiBup_oTd9m4xWMAzUdQtWvBcAAUl-G4b6_YLVyrksRJVe66Svch5BfQnlE2sZAK_rhZ8CSNTKQxQeHVemI9enxjq9OybLh7alAVT94GtHh-O2czJKt8NussxG41uzt33U3R3Kcovd_nj7TDTy_eJDPjjnVfNVPg514P95lE5jX4ejGjWU5FbzLpv2jddW77tz59RkXB395Lovn_5IpNz9vR81vu78QgsqGpei1wUdShzoZvar4Det-VdLRCnUhpRsRoodHDHRoSgDg6xTUmHErIBC0SRyUK0xn81PXEGCv7kcBwfoydPb6aXD-ywIJr-210WJG6QsfFqfRzGpvhQ5jDG276XknB4CS4P9kZsF-TeW61NUFbPmJHhZGG69mrpR2ibqxdycLScBB4aLNbI8Vf9ue-o-JRuULhmcL3-DgAA__8.mvDCHA"
	caseSetupID        = "01a1f78c-52b8-7c3a-9f00-0000000000e1"
	caseFingerprint    = "734b aaea 804e 1065 4148"
)

// caseDatabase is a collected database through Supabase's pooler.
var caseDatabase = setupcode.Address{Host: "aws-0-eu-central-1.pooler.supabase.com", Port: 6543, Database: "postgres", Tenant: "abcdefghijklmnopqrst"}

// caseDatabaseName is caseDatabase as the person reads it, named by the
// engine's providers.
var caseDatabaseName = caseDatabase.Name(setupbackend.Providers())

// connectOnlySetup is the fixture's pending setup in engine.json.
func connectOnlySetup(expires time.Time) config.Setup {
	return config.Setup{
		SetupID: caseSetupID, Kind: guardmodel.SetupInstall, GuardVersion: guard.LatestVersion(),
		ExpiresAt: expires.UTC().Format(time.RFC3339), Code: connectOnlyFixture, Fingerprint: caseFingerprint, AwaitingAddress: true,
	}
}

type fakeHandoff struct {
	st      handoff.State
	err     error
	asked   []bool
	statusN int
}

func (f *fakeHandoff) State() handoff.State { return f.st }

func (f *fakeHandoff) StatusCollect(context.Context) handoff.State {
	f.statusN++
	return f.st
}

func (f *fakeHandoff) Confirm(_ context.Context, id string, db setupcode.Address, yes bool) (handoff.Answer, error) {
	f.asked = append(f.asked, yes)
	if f.err != nil {
		return handoff.Answer{}, f.err
	}
	if id != f.st.Setup.SetupID || f.st.Database == nil || db != *f.st.Database {
		return handoff.Answer{}, handoff.ErrNotWaiting
	}
	return handoff.Answer{Confirmed: yes, Database: db}, nil
}

// answerNo is confirm_database's answer that refuses the collected
// database.
const answerNo = "NO"

func connectOnlyServer(t *testing.T, operatedBy string, h handoff.Handoff) handoffmcp.ConnectOnly {
	t.Helper()
	cmds, err := newCommands("bot", "", "linux", osservice.Manager())
	require.NoError(t, err)
	return handoffmcp.ConnectOnly{
		Errors: pgerrors.Map(), LatestGuardVersion: guard.LatestVersion,
		Name: "bot", Commands: cmds, OperatedBy: operatedBy, PagesBase: "https://portal.basaltvault.app",
		ConnectBudget: links.DefaultBudget, Handoff: h,
		Log: slog.New(slog.DiscardHandler), Now: func() time.Time { return statusNow },
		Guide: connectOnlyGuide,
	}
}

// connectOnlyStatusOf is ConnectOnly's status for the hand-off state st.
func connectOnlyStatusOf(operatedBy string, st handoff.State) func(t *testing.T) guidance.StatusReport {
	return func(t *testing.T) guidance.StatusReport {
		t.Helper()
		r, err := connectOnlyServer(t, operatedBy, &fakeHandoff{st: st}).Status(context.Background())
		require.NoError(t, err)
		return r
	}
}

func connectOnlyStatusCases(operatedBy string) map[string]statusCase {
	soon := statusNow.Add(time.Hour)
	waiting := connectOnlySetup(soon)
	db := caseDatabase
	refused := waiting
	refused.AwaitingAddress, refused.Refused = false, true
	confirmed := waiting
	confirmed.AwaitingAddress = false
	return map[string]statusCase{
		"CONFIRM_DATABASE": {state: guardmodel.GuardUnknown, report: connectOnlyStatusOf(operatedBy, handoff.State{Setup: waiting, Phase: handoff.PhaseConfirm, Database: &db, DatabaseName: caseDatabaseName})},
		"DATABASE_REFUSED": {state: guardmodel.GuardUnknown, report: connectOnlyStatusOf(operatedBy, handoff.State{Setup: refused, Phase: handoff.PhaseRefused})},
		"DATABASE_UNREACHABLE_FROM_BOT": {state: guardmodel.GuardUnknown, report: connectOnlyStatusOf(operatedBy, handoff.State{
			Setup: waiting, Phase: handoff.PhaseWaiting, Problem: handoff.ProblemUnreachable, Database: &db, DatabaseName: caseDatabaseName,
		})},
		handoff.ProblemTrustRootMismatch: {state: guardmodel.GuardUnknown, report: connectOnlyStatusOf(operatedBy, handoff.State{
			Setup: waiting, Phase: handoff.PhaseWaiting, Problem: handoff.ProblemTrustRootMismatch, Database: &db, DatabaseName: caseDatabaseName,
		})},
		handoff.ProblemAddressInvalid: {state: guardmodel.GuardUnknown, report: connectOnlyStatusOf(operatedBy, handoff.State{Setup: waiting, Phase: handoff.PhaseWaiting, Problem: handoff.ProblemAddressInvalid})},
		handoff.ProblemClockSkew:      {state: guardmodel.GuardUnknown, report: connectOnlyStatusOf(operatedBy, handoff.State{Setup: waiting, Phase: handoff.PhaseWaiting, Problem: handoff.ProblemClockSkew})},
		handoff.ProblemEngineAsRoot:   {state: guardmodel.GuardUnknown, report: connectOnlyStatusOf(operatedBy, handoff.State{Setup: waiting, Phase: handoff.PhaseWaiting, Problem: handoff.ProblemEngineAsRoot})},
		"SETUP_NOT_FOUND": {state: guardmodel.GuardOK, report: func(t *testing.T) guidance.StatusReport {
			t.Helper()
			return operatedStatus(&fakeProbe{st: guardAt(guardmodel.GuardOK, nil, nil)}, 1, &confirmed, operatedBy)(t)
		}},
	}
}

func confirmResultCases() map[string]resultCase {
	build := func(yes bool) func(*testing.T, *Service) (string, []toolresult.Link, []toolresult.NextStep) {
		return func(t *testing.T, s *Service) (string, []toolresult.Link, []toolresult.NextStep) {
			t.Helper()
			r, err := handoff.NewConfirmResult(handoff.Answer{Confirmed: yes, Database: caseDatabase}, s.deps.Core.Commands)
			require.NoError(t, err)
			return r.PersonMessage, r.Links, r.NextSteps
		}
	}
	args := map[string]any{"setupId": caseSetupID, "database": databaseArgOf(caseDatabase), "answer": handoff.AnswerYes}
	return map[string]resultCase{
		resultKey(guidance.ToolConfirmDatabase, "CONFIRMED"): {tool: guidance.ToolConfirmDatabase, args: args, build: build(true)},
		resultKey(guidance.ToolConfirmDatabase, "REFUSED"):   {tool: guidance.ToolConfirmDatabase, args: args, build: build(false)},
	}
}

// While the address is awaited, status shows the connect-only setup with
// the connect link and the waiting message, and collects; every tool but
// status and confirm_database answers SETUP_PENDING with one step: status.
func TestConnectOnlyWaitingServesOnlyStatus(t *testing.T) {
	t.Parallel()
	h := &fakeHandoff{st: handoff.State{Setup: connectOnlySetup(statusNow.Add(time.Hour)), Phase: handoff.PhaseWaiting}}
	c := connectOnlyServer(t, mcpcontract.OperatedByAgent, h)
	srv := mcpserver.NewServer(mcpserver.Info{Name: "basalt", Version: "test"}, degradedTools(c.Call)...)

	r, err := c.Status(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, h.statusN, "status collects")
	require.Equal(t, "PENDING", r.Setup.State)
	require.True(t, r.Setup.ConnectOnly)
	require.Equal(t, caseFingerprint, r.Setup.Fingerprint)
	require.True(t, r.Engine.Reachable)
	require.False(t, r.Ready)
	p := findProblem(t, r, "SETUP_NOT_RUN")
	require.Equal(t, "Waiting for the setup on the connect page. If you already approved it there, open the same link again and approve once more: your bot will connect.", p.Message)
	require.Equal(t, toolresult.ActionOpenLink, p.NextSteps[0].Action)
	require.True(t, strings.HasPrefix(p.NextSteps[0].URL, "https://portal.basaltvault.app/connect#basalt-setup.1."))
	requireStatusSchema(t, statusToolContract(t), r)

	for _, tool := range degradedTools(c.Call) {
		if tool.Name == guidance.ToolStatus || tool.Name == guidance.ToolConfirmDatabase {
			continue
		}
		body, isError := serveCall(t, srv, tool.Name, map[string]any{})
		require.True(t, isError, tool.Name)
		require.Equal(t, guidance.CodeUnavailable, body["code"], tool.Name)
		require.Equal(t, guidance.ReasonSetupPending, body["reason"], tool.Name)
		require.Equal(t, []mcpcontract.StepKind{{Actor: toolresult.ActorAgent, Action: toolresult.ActionCallTool}}, steps(t, body), tool.Name)
	}
	body, isError := serveCall(t, srv, guidance.ToolConfirmDatabase, map[string]any{
		"setupId": caseSetupID, "database": databaseArgOf(caseDatabase), "answer": handoff.AnswerYes,
	})
	require.True(t, isError)
	require.Equal(t, guidance.CodeInvalidArgument, body["code"], "nothing waits for confirmation yet")
	require.Equal(t, []bool{true}, h.asked)
}

// After the code expires, status still waits through the collect window and
// does not reprint the expired link. After the window it is SETUP_EXPIRED.
func TestConnectOnlyWaitingAfterExpiryOmitsTheCode(t *testing.T) {
	t.Parallel()
	h := &fakeHandoff{st: handoff.State{Setup: connectOnlySetup(statusNow.Add(-time.Minute)), Phase: handoff.PhaseWaiting}}
	c := connectOnlyServer(t, mcpcontract.OperatedByAgent, h)
	r, err := c.Status(context.Background())
	require.NoError(t, err)
	require.Equal(t, "PENDING", r.Setup.State)
	require.True(t, r.Setup.ConnectOnly)
	require.Empty(t, r.Setup.Fingerprint)
	p := findProblem(t, r, "SETUP_NOT_RUN")
	require.Equal(t, "Waiting for a setup already started on the connect page. The setup link has expired, so it cannot be opened again. If you already approved it there, your bot will connect.", p.Message)
	require.NotEqual(t, toolresult.ActionOpenLink, p.NextSteps[0].Action)
	require.NotContains(t, p.PersonMessage, connectOnlyFixture)
	require.NotContains(t, p.PersonMessage, caseFingerprint)
	require.NotContains(t, p.Message, connectOnlyFixture)
}

func TestConnectOnlyAfterTheCollectWindowIsExpired(t *testing.T) {
	t.Parallel()
	h := &fakeHandoff{st: handoff.State{Setup: connectOnlySetup(statusNow.Add(-31 * time.Minute)), Phase: handoff.PhaseWaiting}}
	c := connectOnlyServer(t, mcpcontract.OperatedByAgent, h)
	r, err := c.Status(context.Background())
	require.NoError(t, err)
	require.Equal(t, handoff.SetupExpired, r.Setup.State)
	require.Empty(t, r.Setup.Fingerprint)
	p := findProblem(t, r, "SETUP_EXPIRED")
	require.NotContains(t, p.PersonMessage, connectOnlyFixture)
}

// Once the probe passed, status names the database and every other tool
// answers DATABASE_NOT_CONFIRMED with the question and the filled-in call.
func TestConnectOnlyConfirmDatabase(t *testing.T) {
	t.Parallel()
	db := caseDatabase
	h := &fakeHandoff{st: handoff.State{Setup: connectOnlySetup(statusNow.Add(time.Hour)), Phase: handoff.PhaseConfirm, Database: &db, DatabaseName: caseDatabaseName}}
	c := connectOnlyServer(t, mcpcontract.OperatedByAgent, h)
	srv := mcpserver.NewServer(mcpserver.Info{Name: "basalt", Version: "test"}, degradedTools(c.Call)...)

	r, err := c.Status(context.Background())
	require.NoError(t, err)
	require.Equal(t, "CONFIRM_DATABASE", r.Setup.State)
	require.Equal(t, &db, r.Setup.Database)
	requireStatusSchema(t, statusToolContract(t), r)
	p := findProblem(t, r, "CONFIRM_DATABASE")
	require.Contains(t, p.NextSteps[0].Text, "The setup points me at Supabase project abcdefghijklmnopqrst, database postgres. Is that your database?")
	call := p.NextSteps[2]
	require.Equal(t, guidance.ToolConfirmDatabase, call.Tool)
	require.Equal(t, caseSetupID, call.Arguments["setupId"])
	require.NotContains(t, call.Arguments, "answer", "the engine never fills in the answer")

	body, isError := serveCall(t, srv, "query", map[string]any{"sql": "SELECT 1"})
	require.True(t, isError)
	require.Equal(t, guidance.ReasonDatabaseNotConfirmed, body["reason"])

	// Another setupId or another database is refused: an answer never
	// confirms a database the person was not asked about.
	other := databaseArgOf(caseDatabase)
	other["database"] = "other"
	body, isError = serveCall(t, srv, guidance.ToolConfirmDatabase, map[string]any{"setupId": caseSetupID, "database": other, "answer": handoff.AnswerYes})
	require.True(t, isError)
	require.Equal(t, guidance.CodeInvalidArgument, body["code"])
	body, isError = serveCall(t, srv, guidance.ToolConfirmDatabase, map[string]any{"setupId": caseSetupID, "database": databaseArgOf(caseDatabase), "answer": "MAYBE"})
	require.True(t, isError)
	require.Equal(t, guidance.CodeInvalidArgument, body["code"])

	body, isError = serveCall(t, srv, guidance.ToolConfirmDatabase, map[string]any{"setupId": caseSetupID, "database": databaseArgOf(caseDatabase), "answer": answerNo})
	require.False(t, isError, "%v", body)
	require.Equal(t, "REFUSED", body["state"])
	require.NotEmpty(t, body["personMessage"])
	tool, ok := mcpcontract.Find(mcpcontract.MustLoad(), guidance.ToolConfirmDatabase)
	require.True(t, ok)
	raw, err := json.Marshal(body)
	require.NoError(t, err)
	require.NoError(t, stepcatalogtest.ValidateSchema(tool.OutputSchema, body), string(raw))
}

func statusToolContract(t *testing.T) mcpcontract.Tool {
	t.Helper()
	tool, ok := mcpcontract.Find(mcpcontract.MustLoad(), guidance.ToolStatus)
	require.True(t, ok)
	return tool
}

// A served agent with no connect-only setup answers confirm_database with
// INVALID_ARGUMENT, before any admission.
func TestConfirmDatabaseOnAServedAgent(t *testing.T) {
	t.Parallel()
	s := NewService(deps())
	srv := mcpserver.NewServer(mcpserver.Info{Name: "basalt", Version: "test"}, AgentTools(s)...)
	body, isError := serveCall(t, srv, guidance.ToolConfirmDatabase, map[string]any{"setupId": caseSetupID, "database": databaseArgOf(caseDatabase), "answer": handoff.AnswerYes})
	require.True(t, isError)
	require.Equal(t, guidance.CodeInvalidArgument, body["code"])
}

// The shim reports a refused connect-only setup from engine.json, and a
// waiting one with its connect link.
func TestEngineDownReportsAConnectOnlySetup(t *testing.T) {
	t.Parallel()
	cmds, err := newCommands("bot", "", "linux", osservice.Manager())
	require.NoError(t, err)
	waiting := connectOnlySetup(statusNow.Add(time.Hour))
	refused := waiting
	refused.AwaitingAddress, refused.Refused = false, true
	for _, tc := range []struct {
		setup config.Setup
		state string
		code  string
	}{
		{waiting, "PENDING", "SETUP_NOT_RUN"},
		{refused, "REFUSED", "DATABASE_REFUSED"},
	} {
		cfg := &config.Config{SocketDir: "/run/basalt", OperatedBy: mcpcontract.OperatedByAgent, Agents: []config.Agent{{
			Name: "bot", OSUser: "bot", Store: config.PostgresStore(statusCredential), Setup: &tc.setup,
		}}}
		r, err := statussvc.EngineDownStatusAfterStart(testEngineHost(), "bot", cmds, cfg, nil, "test", statusNow, "", "")
		require.NoError(t, err)
		require.Equal(t, tc.state, r.Setup.State)
		require.True(t, r.Setup.ConnectOnly)
		findProblem(t, r, tc.code)
	}
}

// databaseArgOf is db as confirm_database takes it.
func databaseArgOf(db setupcode.Address) map[string]any {
	out := map[string]any{"host": db.Host, "port": db.Port, "database": db.Database}
	if db.Tenant != "" {
		out["tenant"] = db.Tenant
	}
	return out
}
