// Package connecthandoff holds the types the handoff domain's port to the
// connect service is written in: the signed CollectAddress and ReportReach
// requests, the collected address with its hold's phase, and the refusals
// (CONTRACT.md, Connect refusals) as the engine's own error values. The
// adapter (internal/handoff/out/connectrpc) fills and maps them;
// internal/handoff signs the requests and decides on the answers. Types
// only.
package connecthandoff

import (
	"errors"
	"fmt"
	"time"

	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
)

// CollectRequest is a signed CollectAddress call. EnginePublicKey and
// Signature are base64url without padding; Time is RFC 3339 in UTC.
type CollectRequest struct {
	SetupID         string
	EnginePublicKey string
	Time            string
	Signature       string
}

// ReachReport is a signed ReportReach call. Address is the canonical form
// that was signed; Result is REACHABLE or UNREACHABLE and Reason is empty
// when the engine reached it. EnginePublicKey, Time and Signature are as in
// CollectRequest.
type ReachReport struct {
	SetupID         string
	EnginePublicKey string
	Time            string
	Address         setupcode.Address
	Result          string
	Reason          string
	Signature       string
}

// RemovedReport is a signed ReportRemoved call: Result is REMOVED or KEPT,
// and Reason is empty with REMOVED. EnginePublicKey, Time and Signature are
// as in CollectRequest.
type RemovedReport struct {
	SetupID         string
	EnginePublicKey string
	Time            string
	Result          string
	Reason          string
	Signature       string
}

// RenewRequest is a signed RenewRelayGrant call (CONTRACT.md, Accounts on
// the connect service, Renewing a relay grant). RelayGrant is the grant the
// engine holds now; EnginePublicKey, Time and Signature are as in
// CollectRequest. It names no database: the access is the grant's
// accessId. The grant names the person's database: nothing logs it.
type RenewRequest struct {
	RelayGrant      string
	EnginePublicKey string
	Time            string
	Signature       string
}

// LinkRequest is a signed LinkAccess call (CONTRACT.md, Accounts on the
// connect service, The engine's signed link): Address is the address the
// person confirmed, in the canonical form that was signed. EnginePublicKey,
// Time and Signature are as in CollectRequest.
type LinkRequest struct {
	SetupID         string
	EnginePublicKey string
	Time            string
	Address         setupcode.Address
	Signature       string
}

// The phases of a hold (CONTRACT.md, Connect, The reach check).
const (
	// HoldRemoved is RunRemove's hold for a removal link's code: BasaltDB
	// was removed from the address (CONTRACT.md, Connect, The removal
	// hand-off).
	HoldRemoved = "REMOVED"
	// HoldPreview is CheckSetup's hold: the person has not approved yet,
	// so the engine only checks, probes and reports.
	HoldPreview = "PREVIEW"
	// HoldSetUp is RunSetup's hold: the setup ran, and the engine asks the
	// person about the database after a probe that passed.
	HoldSetUp = "SET_UP"
)

// Collected is an address the connect service handed over, unchecked (see
// Address.Check and Probe), with its hold's phase: HoldPreview, HoldSetUp,
// or anything else the service sent, which the engine treats as a preview.
type Collected struct {
	Address setupcode.Address
	Phase   string
	// TrustRoot is the SHA-256 of the certificate authority the person
	// trusted on the connect page for the address's host, or "". It adds
	// no trust by itself: Prober.Approve checks it against the chain the
	// engine reads.
	TrustRoot string
	// RelayGrant is the database relay's grant that came with a SET_UP
	// address, or "": the connect service hands one only for a setup code
	// marked WEB_ONLY whose approval showed the relay's disclosure. The
	// engine ignores it unless PathChooser finds the network still web-only.
	RelayGrant string
}

// SetUp reports whether the address is the setup's own: only then may the
// engine ask the person about it. Any phase but SET_UP is a preview.
func (c Collected) SetUp() bool { return c.Phase == HoldSetUp }

// Removed reports whether the hold is a removal's: BasaltDB was removed
// from the address. It is never a setup's, and a setup never reads it.
func (c Collected) Removed() bool { return c.Phase == HoldRemoved }

var (
	// ErrNotHeld is HANDOFF_UNKNOWN: no hold for this setup and key (the
	// setup has not run, the hold expired or the service restarted).
	ErrNotHeld = errors.New("the connect service holds no address for this setup yet")
	// ErrClockSkew is CLOCK_SKEW: the engine's clock is more than 5 minutes
	// off the service's.
	ErrClockSkew = errors.New("the clock of the bot's machine is more than 5 minutes off")
)

// ErrUnavailable is the ConnectRPC code unavailable, whatever its reason
// (ACCOUNT_SERVICE_UNAVAILABLE, or a service that cannot be reached): never
// a refusal of the account. The engine keeps its grant, or keeps polling.
var ErrUnavailable = errors.New("the connect service or its account service did not answer; the engine tries again")

// ErrUnimplemented is the ConnectRPC code unimplemented: a connect service
// that does not serve the call (an older deploy). The engine ends that
// link (CONTRACT.md, Accounts on the connect service, The engine's signed
// link).
var ErrUnimplemented = errors.New("the connect service does not serve this call")

// The account refusals of a web-only setup's collect and of a relay grant's
// renewal (CONTRACT.md, Connect refusals, and Accounts on the connect
// service). The messages name nothing of another account or database.
var (
	// ErrRelayRevoked is REVOKED: the access was turned off in the
	// BasaltVault account (or moved to another database, or BasaltDB was
	// removed from it).
	ErrRelayRevoked = errors.New("the database relay was turned off for this database in the BasaltVault account")
	// ErrRelayPlan is PLAN: at renewal, the account's limits no longer
	// allow this database.
	ErrRelayPlan = errors.New("the BasaltVault account's alpha limits allow fewer databases through the database relay")
	// ErrRelayDatabaseLimit is DATABASE_LIMIT: at collect, the account
	// already uses the relay for as many databases as its limits allow.
	ErrRelayDatabaseLimit = errors.New("the BasaltVault account already uses the database relay for as many databases as its limits allow")
	// ErrRelayAccountDeleted is ACCOUNT_DELETED.
	ErrRelayAccountDeleted = errors.New("the BasaltVault account was deleted")
	// ErrRelayOtherAccount is ACCESS_OTHER_ACCOUNT: at collect, this
	// engine's access for this agent is active under another BasaltVault
	// account.
	ErrRelayOtherAccount = errors.New("this database access belongs to another BasaltVault account")
	// ErrRelayGrantTooOld is GRANT_TOO_OLD: the grant expired more than 7
	// days ago.
	ErrRelayGrantTooOld = errors.New("the database relay grant ran out more than 7 days ago")
	// ErrRelayGrantInvalid is GRANT_INVALID: the connect service does not
	// accept the grant, the key or the signature.
	ErrRelayGrantInvalid = errors.New("the connect service does not accept the database relay grant")
)

// RateLimitedError is RATE_LIMITED: wait After before the next call.
type RateLimitedError struct{ After time.Duration }

func (e *RateLimitedError) Error() string {
	return fmt.Sprintf("the connect service asks to wait %s before collecting again", e.After)
}
