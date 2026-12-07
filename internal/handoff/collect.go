package handoff

import (
	"context"
	"encoding/base64"
	"errors"
	"time"

	"github.com/basaltdbhq/basaltdb/internal/core/channel"
	"github.com/basaltdbhq/basaltdb/internal/core/connecthandoff"
	"github.com/basaltdbhq/basaltdb/internal/core/controlplane"
	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
)

// ServiceURL is the connect service the engine collects from: the control
// plane's.
const ServiceURL = controlplane.ConnectURL

// collectTimeout bounds one CollectAddress or ReportReach call.
const collectTimeout = 20 * time.Second

// The refusals CollectAddress and ReportReach answer with (CONTRACT.md,
// Connect refusals), as the connect service's adapter maps them.
var (
	// ErrNotHeld is HANDOFF_UNKNOWN: no hold for this setup and key (the
	// setup has not run, the hold expired or the service restarted).
	ErrNotHeld = connecthandoff.ErrNotHeld
	// ErrClockSkew is CLOCK_SKEW: the engine's clock is more than 5 minutes
	// off the service's.
	ErrClockSkew = connecthandoff.ErrClockSkew
	// ErrUnavailable is the code unavailable: the connect service or its
	// account service did not answer (ACCOUNT_SERVICE_UNAVAILABLE). Never a
	// refusal: the engine keeps polling, or keeps its grant.
	ErrUnavailable = connecthandoff.ErrUnavailable
	// ErrUnimplemented is a connect service that does not serve the call:
	// the engine ends that link.
	ErrUnimplemented = connecthandoff.ErrUnimplemented
)

// RateLimitedError is RATE_LIMITED: wait After before the next call.
type RateLimitedError = connecthandoff.RateLimitedError

// Client calls the connect service's CollectAddress and ReportReach.
type Client struct {
	rpc    SetupService
	signer Signer
	now    func() time.Time
	// schedule is the engine's shared schedule its Collect and Link calls
	// take turns on; nil makes them at once.
	schedule *Schedule
}

// Paced is c with its Collect and Link calls on the engine's shared
// schedule s (CONTRACT.md, Connect, Connect limits).
func (c *Client) Paced(s *Schedule) *Client {
	out := *c
	out.schedule = s
	return &out
}

// turn waits for the call's turn on the schedule, then makes it with call;
// a RATE_LIMITED answer holds every call of the schedule back.
func turn[T any](ctx context.Context, c *Client, call func() (T, error)) (T, error) {
	var zero T
	if err := c.schedule.Wait(ctx); err != nil {
		return zero, err
	}
	out, err := call()
	var rl *RateLimitedError
	if errors.As(err, &rl) {
		c.schedule.Limited(rl.After)
	}
	return out, err
}

// NewClient is a client of the connect service that rpc calls
// (out/connectrpc, at ServiceURL outside tests), signing with signer. The
// signed audience is always the contract's, whatever address rpc calls.
func NewClient(rpc SetupService, signer Signer, now func() time.Time) *Client {
	if signer == nil || now == nil {
		panic("handoff: a client needs a signer and a clock")
	}
	return &Client{rpc: rpc, signer: signer, now: now}
}

var b64 = base64.RawURLEncoding

// The phases of a hold (CONTRACT.md, Connect, The reach check).
const (
	// HoldPreview is CheckSetup's hold: the person has not approved yet,
	// so the engine only checks, probes and reports.
	HoldPreview = connecthandoff.HoldPreview
	// HoldSetUp is RunSetup's hold: the setup ran, and the engine asks the
	// person about the database after a probe that passed.
	HoldSetUp = connecthandoff.HoldSetUp
	// HoldRemoved is RunRemove's hold for a removal link's code: the
	// engine removes itself (SelfRemove).
	HoldRemoved = connecthandoff.HoldRemoved
)

// Collected is an address the connect service handed over, unchecked (see
// Address.Check and Probe), with its hold's phase; SetUp reports whether it
// is the setup's own.
type Collected = connecthandoff.Collected

// Collect asks for the address of setupID, whose code's fingerprint is
// fingerprint: the address the service holds and its phase, ErrNotHeld,
// ErrClockSkew, a *RateLimitedError, or another error for a service that
// did not answer.
func (c *Client) Collect(ctx context.Context, setupID, fingerprint string) (Collected, error) {
	return turn(ctx, c, func() (Collected, error) {
		at := c.at()
		sig, err := c.signer.Sign(channel.ContextConnectCollect, channel.ConnectCollectBody(setupID, fingerprint, at))
		if err != nil {
			return Collected{}, err
		}
		ctx, cancel := context.WithTimeout(ctx, collectTimeout)
		defer cancel()
		return c.rpc.CollectAddress(ctx, connecthandoff.CollectRequest{
			SetupID: setupID, EnginePublicKey: b64.EncodeToString(c.signer.PublicKeySPKI()), Time: at, Signature: b64.EncodeToString(sig),
		})
	})
}

// Link sends LinkAccess for setupID, whose code's fingerprint is
// fingerprint, signed over a, the address the person confirmed, in its
// canonical form (CONTRACT.md, Accounts on the connect service, The
// engine's signed link). It answers the direct access's grant (a relay
// grant token whose aud is the connect service, "" while the service has
// none for the access yet) when the service accepted it, ErrNotHeld,
// ErrClockSkew, a *RateLimitedError, ErrUnimplemented, ErrUnavailable, or
// another error for a service that did not answer.
func (c *Client) Link(ctx context.Context, setupID, fingerprint string, a setupcode.Address) (string, error) {
	return turn(ctx, c, func() (string, error) {
		at, canon := c.at(), a.Canonical()
		body := channel.ConnectLinkBody(setupID, fingerprint, at, canon.Host, canon.Port, canon.Database, canon.Tenant)
		sig, err := c.signer.Sign(channel.ContextConnectLink, body)
		if err != nil {
			return "", err
		}
		ctx, cancel := context.WithTimeout(ctx, collectTimeout)
		defer cancel()
		return c.rpc.LinkAccess(ctx, connecthandoff.LinkRequest{
			SetupID: setupID, EnginePublicKey: b64.EncodeToString(c.signer.PublicKeySPKI()), Time: at,
			Address: canon, Signature: b64.EncodeToString(sig),
		})
	})
}

func (c *Client) at() string { return c.now().UTC().Truncate(time.Second).Format(time.RFC3339) }

// The results of ReportRemoved (CONTRACT.md, Connect, The removal
// hand-off): REMOVED, or KEPT with one of the Kept reasons.
const (
	RemovedAll  = "REMOVED"
	RemovedKept = "KEPT"
	// KeptOtherAgents: the engine serves other agents, so it stays.
	KeptOtherAgents = "OTHER_AGENTS"
	// KeptCredentialFile: the agent's credential file is outside the
	// engine's folders and not a plain file of the engine's user.
	KeptCredentialFile = "CREDENTIAL_FILE_KEPT" //nolint:gosec // a report reason, not a credential
	// KeptService: a service engine, which its removal job removes.
	KeptService = "SERVICE"
	// KeptDeleteFailed: a folder or file of the engine could not be
	// deleted.
	KeptDeleteFailed = "DELETE_FAILED"
)

// ReportRemoved tells the service that the engine removed itself after it
// collected the REMOVED hold of setupID: reason is empty for RemovedAll.
// It signs with the key in memory, so it works after the key file is gone.
// The refusals are Collect's.
func (c *Client) ReportRemoved(ctx context.Context, setupID, fingerprint, result, reason string) error {
	at := c.at()
	sig, err := c.signer.Sign(channel.ContextConnectRemoved, channel.ConnectRemovedBody(setupID, fingerprint, at, result, reason))
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, collectTimeout)
	defer cancel()
	return c.rpc.ReportRemoved(ctx, connecthandoff.RemovedReport{
		SetupID: setupID, EnginePublicKey: b64.EncodeToString(c.signer.PublicKeySPKI()), Time: at,
		Result: result, Reason: reason, Signature: b64.EncodeToString(sig),
	})
}

// Report tells the service whether the engine reached a, which passed the
// shape rules (CONTRACT.md, Connect, The reach check): r.Reason is empty
// when r reached it. The address is sent and signed in its canonical form.
// The refusals are Collect's.
func (c *Client) Report(ctx context.Context, setupID, fingerprint string, a setupcode.Address, r Reach) error {
	at, canon := c.at(), a.Canonical()
	result := ResultReachable
	if r.Reason != "" {
		result = ResultUnreachable
	}
	body := channel.ConnectReachBody(setupID, fingerprint, at, canon.Host, canon.Port, canon.Database, canon.Tenant, result, r.Reason)
	sig, err := c.signer.Sign(channel.ContextConnectReach, body)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, collectTimeout)
	defer cancel()
	return c.rpc.ReportReach(ctx, connecthandoff.ReachReport{
		SetupID: setupID, EnginePublicKey: b64.EncodeToString(c.signer.PublicKeySPKI()), Time: at,
		Address: canon, Result: result, Reason: r.Reason, Signature: b64.EncodeToString(sig),
	})
}

// Renew asks the connect service for a new relay grant for token, the
// agent's grant now (CONTRACT.md, Accounts on the connect service, Renewing
// a relay grant). It signs the grant's jti and the time and names no
// database: the access is the grant's accessId, which the connect service
// signed. Its errors are the renewal refusals
// (ErrGrantRevoked and the rest), ErrUnavailable, ErrClockSkew, a
// *RateLimitedError, or another error for a service that did not answer.
func (c *Client) Renew(ctx context.Context, token string) (string, error) {
	gr, err := relaygrant.Parse(token)
	if err != nil {
		return "", ErrGrantNotOurs
	}
	at := c.at()
	sig, err := c.signer.Sign(channel.ContextConnectRenew, channel.ConnectRenewBody(gr.GrantID, at))
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, collectTimeout)
	defer cancel()
	return c.rpc.RenewRelayGrant(ctx, connecthandoff.RenewRequest{
		RelayGrant:      token,
		EnginePublicKey: b64.EncodeToString(c.signer.PublicKeySPKI()), Time: at, Signature: b64.EncodeToString(sig),
	})
}
