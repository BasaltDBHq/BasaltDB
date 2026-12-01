package revert

import (
	"context"
	"fmt"
	"strings"
	"time"

	linksvc "github.com/basaltdbhq/basaltdb/internal/links"

	"github.com/google/uuid"

	"github.com/basaltdbhq/basaltdb/internal/core/action"
	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/core/links"
	"github.com/basaltdbhq/basaltdb/internal/core/revert"
	"github.com/basaltdbhq/basaltdb/internal/core/revertstore"
	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
)

// request_revert's next steps, per api/mcp/errors/next-steps.json and the
// actionable-errors design (section 4.3): results REQUESTED, WAIT_ENDED,
// APPLYING, APPLIED and EXPIRED, and the error cases the tool returns.

// reviseRequestRevert: call request_revert again, with what the agent adds.
func reviseRequestRevert(args map[string]any, text string) toolresult.NextStep {
	return toolresult.NextStep{Actor: toolresult.ActorAgent, Action: toolresult.ActionReviseCall, Text: text, Tool: guidance.ToolRequestRevert, Arguments: args}
}

// requestedSteps: the person signs at link, the agent waits once.
func requestedSteps(id uuid.UUID, link string, reviewOnly bool) []toolresult.NextStep {
	if reviewOnly {
		return reviewOnlyRevertSteps(id, link)
	}
	return []toolresult.NextStep{
		guidance.OpenLink(link, "Open the link, review the rows and sign with your passkey."),
		guidance.CallTool(guidance.ToolRequestRevert, map[string]any{guidance.ArgRevertID: id.String(), guidance.ArgWaitForSignature: int(DefaultRevertWait.Seconds())},
			fmt.Sprintf("In this turn, call request_revert once with revertId: it waits up to %d seconds.", int(DefaultRevertWait.Seconds()))),
	}
}

// reviewOnlyRevertSteps: the request handed over a long or hash link,
// which no page can sign (no local pages, and no live Vault connection). A
// wait cannot succeed: the agent ends its turn and, once status shows the
// Vault connected again, reissues the link, which is then a short link.
func reviewOnlyRevertSteps(id uuid.UUID, link string) []toolresult.NextStep {
	return []toolresult.NextStep{
		guidance.OpenLink(link, "Open the link to review the rows. It cannot be signed yet."),
		guidance.AgentStep(toolresult.ActionEndTurn, "Do not wait: this link cannot be signed. End your turn, showing personMessage."),
		guidance.CallTool(guidance.ToolRequestRevert, map[string]any{guidance.ArgRevertID: id.String(), linksvc.ArgReissueLink: true},
			"Once status shows the Vault connected, call this for a link the person can sign, and show it."),
	}
}

// The person's OPEN_LINK text after a wait: the short link given earlier
// (the step carries no url), or, when the engine serves no pages, the long
// link the step carries.
const (
	waitEndedShortLink = "Open the short link the agent gave you earlier and sign with your passkey."
	waitEndedLongLink  = "Open the link to review it. It cannot be signed: ask the agent for a new link later."
)

// waitEndedSteps: not signed yet. The person signs at the link already
// given (link is "" with local pages: the agent shows the short link it
// still has; else the long link); the agent does not wait again, and gets
// a fresh short link only when the person lost theirs.
func waitEndedSteps(id uuid.UUID, link, open string) []toolresult.NextStep {
	return []toolresult.NextStep{
		guidance.OpenLink(link, open),
		guidance.PersonStep(toolresult.ActionTellAgent, "Tell the agent when you have signed, or that you lost the link."),
		guidance.AgentStep(toolresult.ActionEndTurn, "Do not wait again: end your turn, showing personMessage and the revert link you gave earlier."),
		guidance.CallTool(guidance.ToolRequestRevert, map[string]any{guidance.ArgRevertID: id.String(), guidance.ArgWaitForSignature: 0},
			"When the person says they signed, call it once more; it returns at once."),
		guidance.CallTool(guidance.ToolRequestRevert, map[string]any{guidance.ArgRevertID: id.String(), linksvc.ArgReissueLink: true},
			"For a lost link, or when the person asks for a new one, call this: it gives a fresh link and the old one stops working."),
	}
}

// widenedMessage opens every wait-form personMessage for a revert the
// person widened (CONTRACT.md, request_revert, Wait form).
const widenedMessage = "You changed the scope on the signing page; the agent cannot see what you added."

// widenedWaitSteps: a widened revert not signed yet. The steps of
// waitEndedSteps, but the person signs on the page they widened on (the
// agent holds no link to it), and a reissue resets the revert to the
// agent's proposal (owner, Q8).
func widenedWaitSteps(id uuid.UUID) []toolresult.NextStep {
	return []toolresult.NextStep{
		guidance.OpenLink("", "Sign with your passkey on the page where you changed the scope."),
		guidance.PersonStep(toolresult.ActionTellAgent, "Tell the agent when you have signed."),
		guidance.AgentStep(toolresult.ActionEndTurn, "Do not wait again: end your turn, showing personMessage; you have no link to the person's scope."),
		guidance.CallTool(guidance.ToolRequestRevert, map[string]any{guidance.ArgRevertID: id.String(), guidance.ArgWaitForSignature: 0},
			"When the person says they signed, call it once more; it returns at once."),
		guidance.CallTool(guidance.ToolRequestRevert, map[string]any{guidance.ArgRevertID: id.String(), linksvc.ArgReissueLink: true},
			"Only if the person asks for a new link: it resets the revert to your own work, dropping what they added."),
	}
}

func applyingSteps(id uuid.UUID) []toolresult.NextStep {
	return []toolresult.NextStep{guidance.CallTool(guidance.ToolRevertPlan, map[string]any{guidance.ArgRevertID: id.String(), "pending": true, "limit": revert.MaxBatch},
		"Get the pending lines and apply them with apply_revert_batch, until pending is 0.")}
}

func appliedSteps() []toolresult.NextStep {
	return []toolresult.NextStep{guidance.AgentStep(toolresult.ActionStop, "The revert is done; do not request it again.")}
}

// rejectedSteps: the person rejected the revert on the signing page.
func rejectedSteps() []toolresult.NextStep {
	return []toolresult.NextStep{guidance.AgentStep(toolresult.ActionStop,
		"The person rejected the revert and nothing was reverted. Do not request it again on your own.")}
}

// withdrawnText is the step of a revert the agent withdrew.
const withdrawnText = "You withdrew this revert and nothing was reverted. Do not ask the person to sign it; request a new one only when they ask."

func withdrawnSteps() []toolresult.NextStep {
	return []toolresult.NextStep{guidance.AgentStep(toolresult.ActionStop, withdrawnText)}
}

// rejectedMessage is the line for the person about a rejected revert, with
// the note they wrote, if any.
func rejectedMessage(r action.Revert) string {
	msg := "The revert was rejected on the signing page. Nothing was reverted."
	if r.RejectNote != "" {
		msg += " Your note: " + r.RejectNote
	}
	return msg
}

func expiredSteps(r action.Revert) []toolresult.NextStep {
	return []toolresult.NextStep{
		guidance.AgentStep(toolresult.ActionAskPerson, "Tell the person the revert was not signed in time and ask whether to request it again."),
		reviseRequestRevert(scopeArgs(proposalOf(r)),
			"On yes, call request_revert for the same scope with the person's reason as intent."),
	}
}

// scopeArgs names a revert scope as request_revert's arguments, its runs
// and resources filters included, so a request the agent makes from these
// steps covers no more than the person was shown.
func scopeArgs(scope revertstore.Scope) map[string]any {
	args := map[string]any{strings.ToLower(string(scope.Kind)) + "Id": scope.ID.String()}
	if len(scope.Runs) > 0 {
		runs := make([]string, 0, len(scope.Runs))
		for _, id := range scope.Runs {
			runs = append(runs, id.String())
		}
		args["runs"] = runs
	}
	if len(scope.Resources) > 0 {
		args["resources"] = scope.Resources
	}
	return args
}

// proposalOf is the scope of revert r with the runs and tables of the
// select its binding carries (the agent's proposal, or the person's
// narrowing of it), so requesting r again keeps them.
func proposalOf(r action.Revert) revertstore.Scope {
	scope := revertstore.Scope{Kind: revert.Scope(r.Scope), ID: r.ScopeID}
	// The agent's view hides a widened revert's binding (version 20): a new
	// request then names only the revert's scope, a change, run or task of
	// the agent's own (the person widens a run at most to its task), which
	// the guard limits to the agent's own work.
	if r.BindingText == "" {
		return scope
	}
	b, err := revert.ParseBinding(r.BindingText)
	if err != nil {
		// The guard built the binding; one that does not parse fails the
		// revert's link and message first (revertNotice). The steps keep the
		// scope alone, and the page shows the person what a new request holds.
		return scope
	}
	scope.Runs, scope.Resources = b.Select.Runs, b.Select.Resources
	return scope
}

// maxFilterResourceChars is how much of a filter's first resource name a
// person's message shows; the page shows them all.
const maxFilterResourceChars = 32

// filterText names scope's runs and resources filters for a person, "" when
// it has none: the count of runs, the first resource and how many more.
func filterText(scope revertstore.Scope) string {
	var parts []string
	if n := len(scope.Runs); n > 0 {
		parts = append(parts, fmt.Sprintf("%d of its runs", n))
	}
	switch n := len(scope.Resources); {
	case n == 1:
		parts = append(parts, "resource "+guidance.Shown(scope.Resources[0], maxFilterResourceChars))
	case n > 1:
		parts = append(parts, fmt.Sprintf("resources %s and %d more", guidance.Shown(scope.Resources[0], maxFilterResourceChars), n-1))
	}
	if len(parts) == 0 {
		return ""
	}
	return ", only " + strings.Join(parts, " and ")
}

// longRevertLink is r's long link: it carries the whole request, so the
// engine can give it again when the short link is gone.
func (rc *Service) longRevertLink(ctx context.Context, r action.Revert) (string, error) {
	ids, err := rc.delivery.CredentialIDs(ctx)
	if err != nil {
		return "", err
	}
	return revert.Request{RevertID: r.ID, Binding: r.BindingText, Lines: r.Lines, CredentialIDs: ids}.URL(rc.core.PagesBase)
}

func revertNotFound(id uuid.UUID) error {
	return &toolresult.ToolError{
		Code: guidance.CodeNotFound, Reason: guidance.ReasonRevert, Message: fmt.Sprintf(
			"no revert %s requested by this agent: request one with request_revert and a changeId or runId of yours", id),
		NextSteps: []toolresult.NextStep{guidance.AgentStep(toolresult.ActionAskPerson,
			"Ask the person which revert they mean; this agent prepared no revert with that id.")},
	}
}

// signingLink is the OPEN_LINK step of a refusal that sends the person back
// to sign r again, with text after what the step says first. It follows the
// link budget (CONTRACT.md, The request file and pasted blocks): while the
// engine serves the pages the person has the short link, so the step carries
// no url and never the long link; without them it carries the link the
// request handed over (the long link within the budget, else the hash link,
// whose request file the agent already sent; no requestFile again). A
// widened revert has no link: its only one is the page the person widened
// on (the agent cannot read its binding, RS-5).
func (rc *Service) signingLink(ctx context.Context, r action.Revert, text string) (toolresult.NextStep, error) {
	switch {
	case r.Widened:
		return guidance.OpenLink("", text), nil
	case rc.delivery.ShortLinked(r.ID):
		return guidance.OpenLink("", "Open the short link the agent gave you earlier. "+text), nil
	}
	pick, err := rc.restatedRevertLink(ctx, r)
	if err != nil {
		return toolresult.NextStep{}, err
	}
	if pick.Kind == linksvc.LinkPage || pick.Kind == linksvc.LinkNone {
		return guidance.OpenLink("", "Open the short link the agent gave you earlier. "+text), nil
	}
	if pick.Kind == linksvc.LinkHash {
		text = "Open the link with the request file the agent sent you earlier. " + text
	}
	return guidance.OpenLink(pick.URL, text), nil
}

// restatedRevertLink is r's link in a result that names it without issuing
// a new one: the long link while the engine serves the pages (the person has
// the short link), else the link the budget chooses, which over the budget
// is the hash link with its request (CONTRACT.md, The request file and
// pasted blocks).
//
// A request too large for a long link is restated as the page's address:
// linkPage when a short link given earlier carries it, else linkNone
// (CONTRACT.md, Large values, rule 3).
func (rc *Service) restatedRevertLink(ctx context.Context, r action.Revert) (linksvc.HandOver, error) {
	req := linksvc.RevertRequestOf(r)
	long, tooLarge, err := linksvc.LongOrTooLarge(req, func() (string, error) { return rc.longRevertLink(ctx, r) })
	if err != nil {
		return linksvc.HandOver{}, err
	}
	if tooLarge {
		kind := linksvc.LinkNone
		if rc.delivery.CarriesLarge(req.Cost) {
			kind = linksvc.LinkPage
		}
		return linksvc.HandOver{URL: rc.delivery.PageAddress(links.Revert, r.ID), Kind: kind}, nil
	}
	if rc.delivery.ShortLinked(r.ID) {
		return linksvc.HandOver{URL: long, Kind: linksvc.LinkLong}, nil
	}
	return linksvc.ChooseLink("", long, rc.core.LinkBudget, links.RevertFile(r.ID))
}

// revertTitle names revert r for the person, starting lowercase: its scope,
// or for a widened revert no scope, since the agent relays the message and
// the scope the person chose is theirs (RS-5).
func revertTitle(r action.Revert) string {
	if r.Widened {
		return "the revert you widened on the signing page"
	}
	return "the revert of " + scopeText(r.Scope, r.ScopeID)
}

func (rc *Service) badSignature(ctx context.Context, r action.Revert, message string) error {
	open, err := rc.signingLink(ctx, r, signAgainText)
	if err != nil {
		return err
	}
	return rc.badSignatureWith(open, r, message)
}

// The OPEN_LINK texts of the refusals that send the person back to sign.
const (
	signAgainText   = "Sign again on the page; the signature did not verify."
	signRevokedText = "Then sign the revert again with that passkey."
)

// badSignatureWith is REVERT_INVALID BAD_SIGNATURE with open, the step to
// the revert page (signingLink).
func (rc *Service) badSignatureWith(open toolresult.NextStep, r action.Revert, message string) error {
	return &toolresult.ToolError{
		Code: guidance.CodeRevertInvalid, Reason: guidance.ReasonBadSignature, Message: message,
		PersonMessage: fmt.Sprintf("The signature for %s did not verify, so nothing was reverted. Sign again on "+
			"the revert page.", revertTitle(r)),
		NextSteps: []toolresult.NextStep{
			open,
			guidance.AgentStep(toolresult.ActionEndTurn, guidance.StepEndTurnPersonActsNext),
		},
	}
}

func (rc *Service) passkeyRevoked(ctx context.Context, r action.Revert) error {
	open, err := rc.signingLink(ctx, r, signRevokedText)
	if err != nil {
		return err
	}
	return rc.passkeyRevokedWith(open, r)
}

// requestAgainText is the text of the step that prepares an expired revert
// again.
const requestAgainText = "On yes, call request_revert with these arguments and the person's reason as intent; rows already restored are skipped."

// passkeyRevokedWith is REVERT_INVALID PASSKEY_REVOKED with open, the step
// to the revert page (signingLink).
func (rc *Service) passkeyRevokedWith(open toolresult.NextStep, r action.Revert) error {
	return &toolresult.ToolError{
		Code: guidance.CodeRevertInvalid, Reason: guidance.ReasonPasskeyRevoked,
		Message: "the revert was signed by a passkey this database does not know or that was revoked; nothing was reverted",
		PersonMessage: fmt.Sprintf("%s was signed with a passkey this database does not accept (unknown or "+
			"revoked), so nothing was reverted. The agent gives you a link to register the passkey you use; then sign again.",
			guidance.Sentence(revertTitle(r))),
		NextSteps: []toolresult.NextStep{
			{Actor: toolresult.ActorAgent, Action: toolresult.ActionRunCommand, Text: guidance.PasskeyInitText, Command: rc.core.Commands.Init()},
			open,
			guidance.AgentStep(toolresult.ActionEndTurn, guidance.StepEndTurnPersonActsNext),
		},
	}
}

func (rc *Service) rowsChanged(r action.Revert, detail string) error {
	return &toolresult.ToolError{
		Code: guidance.CodeRevertInvalid, Reason: guidance.ReasonRowsChanged,
		Message: "the database refused the revert, nothing was reverted: " + detail,
		PersonMessage: fmt.Sprintf("Rows changed after the preview of %s%s, so nothing was reverted. The agent "+
			"requests it again for you to sign the current rows.", revertTitle(r), filterText(proposalOf(r))),
		NextSteps: []toolresult.NextStep{reviseRequestRevert(scopeArgs(proposalOf(r)),
			"Rows changed after the preview, so nothing was reverted; request it again so the person signs the current rows.")},
	}
}

// nothingSigned is apply_revert's NOTHING_TO_REVERT: the signed scope has
// no row to restore. Its detail names the scope, so the answer is built
// here, without it for a widened revert (RS-5).
func nothingSigned(r action.Revert) error {
	te := &toolresult.ToolError{
		Code: guidance.CodeNothingToRevert, Reason: guidance.ReasonReadsOnly,
		Message:       fmt.Sprintf("revert %s has no row to restore in the scope that was signed; nothing was reverted", r.ID),
		PersonMessage: guidance.Sentence(revertTitle(r)) + " has no row to restore in the scope you signed, so nothing was reverted.",
		NextSteps:     []toolresult.NextStep{guidance.AgentStep(toolresult.ActionStop, "There is nothing to revert; do not retry.")},
	}
	if r.Skipped > 0 {
		te.Reason = guidance.ReasonAllChangedByPeople
		te.PersonMessage = guidance.Sentence(revertTitle(r)) + " has no row to restore: every row in it was changed since by someone " +
			"else, and BasaltDB never overwrites them (people win). Nothing was reverted."
	}
	return te
}

func alreadySigned(r action.Revert) error {
	msg := fmt.Sprintf("revert %s was already signed (status %s); nothing more was applied", r.ID, r.Status)
	if r.Status == action.RevertRejected {
		msg = fmt.Sprintf("revert %s was rejected by the person on the revert page; nothing was reverted", r.ID)
	}
	return &toolresult.ToolError{
		Code: guidance.CodeRevertInvalid, Reason: guidance.ReasonPlanFinished, Message: msg,
		NextSteps: []toolresult.NextStep{
			guidance.CallTool(guidance.ToolRequestRevert, map[string]any{guidance.ArgRevertID: r.ID.String(), guidance.ArgWaitForSignature: 0}, "See the revert's state."),
			guidance.AgentStep(toolresult.ActionStop, "Do not ask the person to sign it again."),
		},
	}
}

// withdrawn is the refusal of revert r, which the agent withdrew: the page
// shows it as withdrawn and takes no signature (CONTRACT.md, Approvals,
// Withdrawn requests).
func withdrawn(r action.Revert) error {
	return &toolresult.ToolError{
		Code: guidance.CodeRevertInvalid, Reason: guidance.ReasonWithdrawn,
		Message:       fmt.Sprintf("revert %s was withdrawn by the agent; nothing was reverted", r.ID),
		PersonMessage: guidance.WithdrawnMessage(r.WithdrawReason),
	}
}

func (rc *Service) revertExpired(r action.Revert) error {
	reason, window := guidance.ReasonNotSigned, "was not signed within an hour"
	if r.SignedAt != nil {
		reason, window = guidance.ReasonNotFinished, fmt.Sprintf("was not finished within %d hours of the signature", int(revert.ApplyWindow.Hours()))
	}
	return &toolresult.ToolError{
		Code: guidance.CodeRevertExpired, Reason: reason,
		Message:       fmt.Sprintf("revert %s expired at %s; nothing more was reverted", r.ID, guidance.TimeText(r.ExpiresAt)),
		PersonMessage: fmt.Sprintf("%s %s, so it expired. To revert it still, ask the agent to prepare it again.", guidance.Sentence(revertTitle(r)), window),
		NextSteps: []toolresult.NextStep{
			guidance.AgentStep(toolresult.ActionAskPerson, "Ask the person whether to prepare it again."),
			reviseRequestRevert(scopeArgs(proposalOf(r)), requestAgainText),
		},
	}
}

// prepareTimeout: the revert is too large to prepare in one MCP call. The
// agent stops and asks the person whether a narrower revert (some runs or
// resources) will do; there is no other way to prepare it. The message names
// the limit the tool ran under: request_revert's prepare has the 100
// seconds of an MCP call, preview_revert the agent's statement timeout.
func (rc *Service) prepareTimeout(tool string, scope revertstore.Scope, storeCode string) error {
	te := &toolresult.ToolError{Code: guidance.CodeQueryTimeout, Reason: guidance.ReasonTimeLimit, StoreCode: storeCode, Message: fmt.Sprintf(
		"preparing the revert of %s %s took longer than the %d seconds an MCP call may take; nothing was prepared. "+
			"A narrower revert, with runs or resources, may fit.",
		strings.ToLower(string(scope.Kind)), scope.ID, int(rc.store.Limits.Prepare.Seconds()))}
	what := "prepare"
	if tool == guidance.ToolPreviewRevert {
		what = "preview"
		te.Message = fmt.Sprintf("previewing the revert of %s %s took longer than %s; nothing was previewed. "+
			"A narrower revert, with runs or resources, may fit.",
			strings.ToLower(string(scope.Kind)), scope.ID, statementLimitText(rc.describe.StatementTimeout()))
	}
	te.PersonMessage = fmt.Sprintf("This revert is too large for the agent to %s in one call, so nothing was prepared. "+
		"The agent can revert a part of it instead: only some runs or resources.", what)
	steps, err := guidance.NewSteps().Stop("This revert is too large to prepare here: do not retry it as it is.").
		AskPerson("Ask the person whether a narrower revert will do: request_revert with runs or resources.").
		EndTurn(guidance.StepEndTurnPersonActsNext).Build()
	if err != nil {
		return err
	}
	te.NextSteps = steps
	return te
}

// statementLimitText names the agent's statement timeout d in a message.
func statementLimitText(d time.Duration) string {
	switch {
	case d <= 0:
		return "the agent's statement timeout"
	case d%time.Second == 0:
		return fmt.Sprintf("the agent's statement timeout of %d seconds", int(d.Seconds()))
	default:
		return fmt.Sprintf("the agent's statement timeout of %s", d)
	}
}

// nothingToRevert tells the cases of nothing to revert apart: the scope
// changed no rows a revert could restore (READS_ONLY), every row was
// already reverted, or people changed every row since (people win).
func (rc *Service) nothingToRevert(ctx context.Context, tool string, scope revertstore.Scope, refused revertstore.RevertRefusalError) error {
	if refused.Reason == revertstore.RevertReadsOnly {
		return rc.nothingToRevertError(ctx, tool, scope, guidance.ReasonReadsOnly, refused.Detail)
	}
	pv, perr := rc.store.Undo.PreviewRevert(ctx, scope, "", 1)
	if perr != nil {
		pv = revertstore.PreviewPage{}
	}
	return rc.nothingToRevertError(ctx, tool, scope, skipReason(pv), refused.Detail)
}

// nothingToRevertError builds NOTHING_TO_REVERT for reason.
func (rc *Service) nothingToRevertError(ctx context.Context, tool string, scope revertstore.Scope, reason, detail string) error {
	what := fmt.Sprintf("%s %s", strings.ToLower(string(scope.Kind)), scope.ID)
	te := &toolresult.ToolError{Code: guidance.CodeNothingToRevert, Reason: reason}
	te.Message = fmt.Sprintf("nothing to revert in %s; nothing was prepared (%s)", what, detail)
	if tool == guidance.ToolRequestRevert {
		te.Message = fmt.Sprintf("nothing to revert in %s; nothing was prepared. preview_revert shows each row and why it is "+
			"skipped (%s)", what, detail)
	}
	b := guidance.NewSteps()
	switch reason {
	case guidance.ReasonReadsOnly:
		te.PersonMessage = fmt.Sprintf("Nothing to revert for %s: it only read data (or inserted rows it deleted again).", what)
		b.Stop("There is nothing to revert; do not retry.")
	case guidance.ReasonAlreadyReverted:
		by, err := rc.store.Records.RevertedBy(ctx, scope)
		if err != nil {
			rc.core.Log.Error("find the revert of a reverted scope", "scope", what, "err", err)
		}
		args, named := map[string]any{}, ""
		if by != uuid.Nil {
			args[guidance.ArgChangeID] = by.String()
			named = fmt.Sprintf(" (the revert's change %s)", by)
		}
		te.PersonMessage = fmt.Sprintf("%s was already reverted%s. Reverting that revert brings the agent's changes back; rows "+
			"someone changed since are left as they are, and you sign it with your passkey.", what, named)
		b.AskPerson("Tell the person it was already reverted; ask whether to undo that revert, which brings your work back.")
		b.ReviseCall(guidance.ToolRequestRevert, args, "On yes, call request_revert with the revert's changeId and the person's reason as intent.")
	default:
		te.PersonMessage = fmt.Sprintf("Nothing to revert for %s: every row it wrote was changed since by someone else, and "+
			"BasaltDB never overwrites them (people win).", what)
		b.Stop("There is nothing to revert; do not retry.")
	}
	if scope.Kind == revert.ScopeTask {
		// The agent's own lines are empty, but other agents' may not be
		// (RS-6): the person widens to them on the signing page of a revert
		// another agent in the task requests.
		te.PersonMessage += " To revert other database accesses' changes in this task, ask an agent that changed rows in it to request " +
			"the revert: you can include the others' changes on its signing page."
	}
	steps, err := b.Build()
	if err != nil {
		return err
	}
	te.NextSteps = steps
	return te
}

// skipReason is why a preview with no line to restore has nothing to revert:
// every line skipped because it was reverted already, or because people
// changed the rows since.
func skipReason(pv revertstore.PreviewPage) string {
	if pv.Lines > 0 && pv.AllAlreadyReverted {
		return guidance.ReasonAlreadyReverted
	}
	return guidance.ReasonAllChangedByPeople
}

// InvalidSteps are REVERT_INVALID's steps, by reason: what the agent does
// about a plan line, an unsigned or finished plan, or a revert that is not its
// own. id is the revert the call named.
func InvalidSteps(b *guidance.Steps, te *toolresult.ToolError, id string) {
	switch te.Reason {
	case guidance.ReasonLineInvalid:
		b.CallTool(guidance.ToolRevertPlan, map[string]any{guidance.ArgRevertID: id, "pending": true}, "Read the plan's pending lines again and send only those.")
	case guidance.ReasonPlanNotSigned:
		b.CallTool(guidance.ToolRevertPlan, map[string]any{guidance.ArgRevertID: id}, "Read the plan: it is not signed yet.")
		b.EndTurn("The person signs the plan on the revert page; end your turn and apply it when they say they signed.")
	case guidance.ReasonPlanFinished:
		b.CallTool(guidance.ToolRevertPlan, map[string]any{guidance.ArgRevertID: id}, "Read the plan's final state.")
		b.Stop("The revert is applied: do not send more lines.")
	case guidance.ReasonNotThisAgent:
		b.Stop("This revert is not one of yours: do not retry.")
	case guidance.ReasonWithdrawn:
		b.Stop("Do not ask the person to sign it: the revert was withdrawn and reverts nothing.")
	default:
		b.Fail(fmt.Errorf("REVERT_INVALID %s needs the revert page's link", te.Reason))
	}
}
