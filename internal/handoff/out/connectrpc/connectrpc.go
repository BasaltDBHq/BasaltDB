// Package connectrpc is the handoff domain's transport to the connect
// service: the generated ConnectRPC client of its SetupService over HTTPS.
// It implements handoff.SetupService (the address hand-off and the renewal
// of a database relay grant): it builds the proto requests from the
// calls handoff.Client signs, and maps the service's refusals to the
// engine's errors in internal/core/connecthandoff.
package connectrpc

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"time"

	"connectrpc.com/connect"

	connectv1 "github.com/basaltdbhq/basaltdb/api/connect/proto/basalt/connect/v1"
	"github.com/basaltdbhq/basaltdb/api/connect/proto/basalt/connect/v1/connectv1connect"
	"github.com/basaltdbhq/basaltdb/internal/core/connecthandoff"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
)

// requestTimeout bounds one call when the caller gives no HTTP client.
const requestTimeout = 20 * time.Second

// The refusals CollectAddress, ReportReach and RenewRelayGrant answer with
// (CONTRACT.md, Connect refusals).
const (
	reasonHandoffUnknown     = "HANDOFF_UNKNOWN"
	reasonClockSkew          = "CLOCK_SKEW"
	reasonRateLimited        = "RATE_LIMITED"
	reasonRevoked            = "REVOKED"
	reasonPlan               = "PLAN"
	reasonDatabaseLimit      = "DATABASE_LIMIT"
	reasonAccountDeleted     = "ACCOUNT_DELETED"
	reasonAccessOtherAccount = "ACCESS_OTHER_ACCOUNT"
	reasonGrantTooOld        = "GRANT_TOO_OLD"
	reasonGrantInvalid       = "GRANT_INVALID"
)

// accountRefusals are the reasons that refuse the account or the grant
// (CONTRACT.md, Accounts on the connect service).
var accountRefusals = map[string]error{
	reasonRevoked:            connecthandoff.ErrRelayRevoked,
	reasonPlan:               connecthandoff.ErrRelayPlan,
	reasonDatabaseLimit:      connecthandoff.ErrRelayDatabaseLimit,
	reasonAccountDeleted:     connecthandoff.ErrRelayAccountDeleted,
	reasonAccessOtherAccount: connecthandoff.ErrRelayOtherAccount,
	reasonGrantTooOld:        connecthandoff.ErrRelayGrantTooOld,
	reasonGrantInvalid:       connecthandoff.ErrRelayGrantInvalid,
}

// Client is the connect service's SetupService, for handoff.Client.
type Client struct {
	rpc connectv1connect.SetupServiceClient
}

// New is a client of the SetupService at baseURL (handoff.ServiceURL
// outside tests) through httpClient, or a client with requestTimeout when
// httpClient is nil.
func New(httpClient *http.Client, baseURL string) *Client {
	if httpClient == nil {
		httpClient = defaultClient()
	}
	return &Client{rpc: connectv1connect.NewSetupServiceClient(httpClient, baseURL)}
}

// defaultClient is the client of an engine: requestTimeout per call, and a
// pooled HTTP/2 connection that went silent (a network that drops idle
// connections without a reset) is pinged and closed after pingAfter, so
// the next poll dials again instead of waiting out requestTimeout on a dead
// connection, call after call.
func defaultClient() *http.Client {
	tr, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return &http.Client{Timeout: requestTimeout}
	}
	tr = tr.Clone()
	tr.HTTP2 = &http.HTTP2Config{SendPingTimeout: pingAfter, PingTimeout: pingWait}
	return &http.Client{Timeout: requestTimeout, Transport: tr}
}

// pingAfter is how long a pooled connection stays silent before it is
// pinged, and pingWait how long the ping waits for its answer before the
// connection is dropped. On a bot's computer (4 Dec) every CollectAddress
// timed out for minutes while curl to the same host answered in 0.18 s: a
// pooled connection had gone dead without a reset and nothing ever checked it.
const (
	pingAfter = 15 * time.Second
	pingWait  = 15 * time.Second
)

// CollectAddress asks for the address the service holds for req's setup.
func (c *Client) CollectAddress(ctx context.Context, req connecthandoff.CollectRequest) (connecthandoff.Collected, error) {
	res, err := c.rpc.CollectAddress(ctx, connect.NewRequest(&connectv1.CollectAddressRequest{
		SetupId: req.SetupID, EnginePublicKey: req.EnginePublicKey, Time: req.Time, Signature: req.Signature,
	}))
	if err != nil {
		return connecthandoff.Collected{}, refusal(err)
	}
	t := res.Msg.GetAddress()
	if t == nil {
		return connecthandoff.Collected{}, errors.New("the connect service answered without an address")
	}
	return connecthandoff.Collected{
		Address:   setupcode.Address{Host: t.GetHost(), Port: int(t.GetPort()), Database: t.GetDatabase(), Tenant: t.GetTenant()},
		Phase:     res.Msg.GetPhase(),
		TrustRoot: res.Msg.GetTrustRoot(),
		// Only a SET_UP hold carries one; the engine checks it before it
		// stores it, and never logs it.
		RelayGrant: res.Msg.GetRelayGrant(),
	}, nil
}

// ReportReach tells the service whether the engine reached req.Address.
func (c *Client) ReportReach(ctx context.Context, req connecthandoff.ReachReport) error {
	a := req.Address
	_, err := c.rpc.ReportReach(ctx, connect.NewRequest(&connectv1.ReportReachRequest{
		SetupId: req.SetupID, EnginePublicKey: req.EnginePublicKey, Time: req.Time,
		Address: &connectv1.Target{Host: a.Host, Port: int32(a.Port), Database: a.Database, Tenant: a.Tenant},
		Result:  req.Result, Reason: req.Reason, Signature: req.Signature,
	}))
	if err != nil {
		return refusal(err)
	}
	return nil
}

// ReportRemoved tells the service that the engine removed itself. A
// service that does not serve the call yet (an older deploy) answers
// unimplemented, which maps to an error that is no refusal: the engine
// exits all the same, and the page waits as it did before.
func (c *Client) ReportRemoved(ctx context.Context, req connecthandoff.RemovedReport) error {
	_, err := c.rpc.ReportRemoved(ctx, connect.NewRequest(&connectv1.ReportRemovedRequest{
		SetupId: req.SetupID, EnginePublicKey: req.EnginePublicKey, Time: req.Time,
		Result: req.Result, Reason: req.Reason, Signature: req.Signature,
	}))
	if err != nil {
		return refusal(err)
	}
	return nil
}

// LinkAccess sends the engine's signed link for req's setup. The service
// answers the direct access's grant once the account service made the
// access active ("" until then), or its refusals.
func (c *Client) LinkAccess(ctx context.Context, req connecthandoff.LinkRequest) (string, error) {
	a := req.Address
	resp, err := c.rpc.LinkAccess(ctx, connect.NewRequest(&connectv1.LinkAccessRequest{
		SetupId: req.SetupID, EnginePublicKey: req.EnginePublicKey, Time: req.Time,
		Address:   &connectv1.Target{Host: a.Host, Port: int32(a.Port), Database: a.Database, Tenant: a.Tenant},
		Signature: req.Signature,
	}))
	if err != nil {
		return "", refusal(err)
	}
	return resp.Msg.GetRelayGrant(), nil
}

// RenewRelayGrant asks for a new relay grant for req.RelayGrant. No grant
// is ever put in an error.
func (c *Client) RenewRelayGrant(ctx context.Context, req connecthandoff.RenewRequest) (string, error) {
	res, err := c.rpc.RenewRelayGrant(ctx, connect.NewRequest(&connectv1.RenewRelayGrantRequest{
		RelayGrant: req.RelayGrant, EnginePublicKey: req.EnginePublicKey, Time: req.Time, Signature: req.Signature,
	}))
	if err != nil {
		return "", refusal(err)
	}
	if res.Msg.GetRelayGrant() == "" {
		return "", errors.New("the connect service answered without a relay grant")
	}
	return res.Msg.GetRelayGrant(), nil
}

// refusal maps the service's refusal to the engine's errors. The service's
// message is never passed on: it is not the engine's to trust. The code
// unavailable is never a refusal, whatever reason it carries
// (ACCOUNT_SERVICE_UNAVAILABLE, or a service that cannot be reached): the
// engine keeps its grant, or keeps polling.
func refusal(err error) error {
	var ce *connect.Error
	if !errors.As(err, &ce) {
		return fmt.Errorf("the connect service did not answer: %w", err)
	}
	if ce.Code() == connect.CodeUnavailable {
		return connecthandoff.ErrUnavailable
	}
	if ce.Code() == connect.CodeUnimplemented {
		return connecthandoff.ErrUnimplemented
	}
	for _, d := range ce.Details() {
		v, derr := d.Value()
		if derr != nil {
			continue
		}
		r, ok := v.(*connectv1.Refusal)
		if !ok {
			continue
		}
		switch r.GetReason() {
		case reasonHandoffUnknown:
			return connecthandoff.ErrNotHeld
		case reasonClockSkew:
			return connecthandoff.ErrClockSkew
		case reasonRateLimited:
			return &connecthandoff.RateLimitedError{After: time.Duration(max(r.GetRetryAfterSeconds(), 1)) * time.Second}
		}
		if refused, ok := accountRefusals[r.GetReason()]; ok {
			return refused
		}
	}
	return fmt.Errorf("the connect service refused the call (%s)", ce.Code())
}
