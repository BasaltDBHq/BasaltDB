package connectrpc_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/require"

	connectv1 "github.com/basaltdbhq/basaltdb/api/connect/proto/basalt/connect/v1"
	"github.com/basaltdbhq/basaltdb/api/connect/proto/basalt/connect/v1/connectv1connect"
	"github.com/basaltdbhq/basaltdb/internal/core/connecthandoff"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
	"github.com/basaltdbhq/basaltdb/internal/handoff"
	"github.com/basaltdbhq/basaltdb/internal/handoff/out/connectrpc"
)

var _ handoff.SetupService = (*connectrpc.Client)(nil)

// setupService answers CollectAddress and ReportReach with collect and
// reach, and records the requests.
type setupService struct {
	connectv1connect.UnimplementedSetupServiceHandler
	collect   func() (*connectv1.CollectAddressResponse, error)
	reach     error
	collected *connectv1.CollectAddressRequest
	reported  *connectv1.ReportReachRequest
	renew     func() (*connectv1.RenewRelayGrantResponse, error)
	renewed   *connectv1.RenewRelayGrantRequest
}

func (s *setupService) RenewRelayGrant(_ context.Context, r *connect.Request[connectv1.RenewRelayGrantRequest]) (*connect.Response[connectv1.RenewRelayGrantResponse], error) {
	s.renewed = r.Msg
	res, err := s.renew()
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(res), nil
}

func (s *setupService) CollectAddress(_ context.Context, r *connect.Request[connectv1.CollectAddressRequest]) (*connect.Response[connectv1.CollectAddressResponse], error) {
	s.collected = r.Msg
	res, err := s.collect()
	if err != nil {
		return nil, err
	}
	return connect.NewResponse(res), nil
}

func (s *setupService) ReportReach(_ context.Context, r *connect.Request[connectv1.ReportReachRequest]) (*connect.Response[connectv1.ReportReachResponse], error) {
	s.reported = r.Msg
	if s.reach != nil {
		return nil, s.reach
	}
	return connect.NewResponse(&connectv1.ReportReachResponse{}), nil
}

func serve(t *testing.T, s *setupService) *connectrpc.Client {
	t.Helper()
	mux := http.NewServeMux()
	mux.Handle(connectv1connect.NewSetupServiceHandler(s))
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return connectrpc.New(srv.Client(), srv.URL)
}

func refused(t *testing.T, code connect.Code, r *connectv1.Refusal) error {
	t.Helper()
	e := connect.NewError(code, errors.New("the service's own words"))
	if r != nil {
		d, err := connect.NewErrorDetail(r)
		require.NoError(t, err)
		e.AddDetail(d)
	}
	return e
}

func TestCollectAddressSendsTheSignedCallAndReadsTheAnswer(t *testing.T) {
	s := &setupService{collect: func() (*connectv1.CollectAddressResponse, error) {
		return &connectv1.CollectAddressResponse{
			Address: &connectv1.Target{Host: "db.example.com", Port: 6543, Database: "app", Tenant: "ref"},
			Phase:   connecthandoff.HoldSetUp, TrustRoot: "root", RelayGrant: "grant",
		}, nil
	}}
	got, err := serve(t, s).CollectAddress(context.Background(), connecthandoff.CollectRequest{SetupID: "id", EnginePublicKey: "key", Time: "at", Signature: "sig"})
	require.NoError(t, err)
	require.Equal(t, connecthandoff.Collected{
		Address: setupcode.Address{Host: "db.example.com", Port: 6543, Database: "app", Tenant: "ref"},
		Phase:   connecthandoff.HoldSetUp, TrustRoot: "root", RelayGrant: "grant",
	}, got)
	require.True(t, got.SetUp())
	require.Equal(t, "id", s.collected.GetSetupId())
	require.Equal(t, "key", s.collected.GetEnginePublicKey())
	require.Equal(t, "at", s.collected.GetTime())
	require.Equal(t, "sig", s.collected.GetSignature())
}

func TestCollectAddressWithoutAnAddressFails(t *testing.T) {
	s := &setupService{collect: func() (*connectv1.CollectAddressResponse, error) {
		return &connectv1.CollectAddressResponse{Phase: connecthandoff.HoldPreview}, nil
	}}
	_, err := serve(t, s).CollectAddress(context.Background(), connecthandoff.CollectRequest{})
	require.EqualError(t, err, "the connect service answered without an address")
}

func TestReportReachSendsTheSignedReport(t *testing.T) {
	s := &setupService{}
	err := serve(t, s).ReportReach(context.Background(), connecthandoff.ReachReport{
		SetupID: "id", EnginePublicKey: "key", Time: "at", Signature: "sig",
		Address: setupcode.Address{Host: "db.example.com", Port: 5432, Database: "app", Tenant: "ref"},
		Result:  "UNREACHABLE", Reason: "BECAUSE",
	})
	require.NoError(t, err)
	r := s.reported
	require.Equal(t, []string{"id", "key", "at", "sig", "UNREACHABLE", "BECAUSE"},
		[]string{r.GetSetupId(), r.GetEnginePublicKey(), r.GetTime(), r.GetSignature(), r.GetResult(), r.GetReason()})
	require.Equal(t, []any{"db.example.com", int32(5432), "app", "ref"},
		[]any{r.GetAddress().GetHost(), r.GetAddress().GetPort(), r.GetAddress().GetDatabase(), r.GetAddress().GetTenant()})
}

// Both calls map the service's refusals to the engine's own errors, with the
// same identity handoff decides on, and never pass the service's message on.
func TestRefusalsMapToTheEnginesErrors(t *testing.T) {
	cases := []struct {
		name   string
		answer func(t *testing.T) error
		check  func(t *testing.T, err error)
	}{
		{"handoff unknown", func(t *testing.T) error {
			return refused(t, connect.CodeNotFound, &connectv1.Refusal{Reason: "HANDOFF_UNKNOWN"})
		}, func(t *testing.T, err error) {
			require.ErrorIs(t, err, handoff.ErrNotHeld)
			require.EqualError(t, err, "the connect service holds no address for this setup yet")
		}},
		{"clock skew", func(t *testing.T) error {
			return refused(t, connect.CodeFailedPrecondition, &connectv1.Refusal{Reason: "CLOCK_SKEW"})
		}, func(t *testing.T, err error) {
			require.ErrorIs(t, err, handoff.ErrClockSkew)
			require.EqualError(t, err, "the clock of the bot's machine is more than 5 minutes off")
		}},
		{"rate limited", func(t *testing.T) error {
			return refused(t, connect.CodeResourceExhausted, &connectv1.Refusal{Reason: "RATE_LIMITED", RetryAfterSeconds: 7})
		}, func(t *testing.T, err error) {
			var rl *handoff.RateLimitedError
			require.ErrorAs(t, err, &rl)
			require.Equal(t, 7*time.Second, rl.After)
			require.EqualError(t, err, "the connect service asks to wait 7s before collecting again")
		}},
		{"rate limited without a wait waits a second", func(t *testing.T) error {
			return refused(t, connect.CodeResourceExhausted, &connectv1.Refusal{Reason: "RATE_LIMITED"})
		}, func(t *testing.T, err error) {
			var rl *handoff.RateLimitedError
			require.ErrorAs(t, err, &rl)
			require.Equal(t, time.Second, rl.After)
		}},
		{"unavailable is never a refusal, whatever its reason", func(t *testing.T) error {
			return refused(t, connect.CodeUnavailable, &connectv1.Refusal{Reason: "ACCOUNT_SERVICE_UNAVAILABLE", RetryAfterSeconds: 5})
		}, func(t *testing.T, err error) {
			require.ErrorIs(t, err, handoff.ErrUnavailable)
		}},
		{"unavailable with a refusal's reason is still unavailable", func(t *testing.T) error {
			return refused(t, connect.CodeUnavailable, &connectv1.Refusal{Reason: "REVOKED"})
		}, func(t *testing.T, err error) {
			require.ErrorIs(t, err, handoff.ErrUnavailable)
			require.NotErrorIs(t, err, handoff.ErrGrantRevoked)
		}},
		{"database limit", func(t *testing.T) error {
			return refused(t, connect.CodeFailedPrecondition, &connectv1.Refusal{Reason: "DATABASE_LIMIT"})
		}, func(t *testing.T, err error) { require.ErrorIs(t, err, handoff.ErrDatabaseLimit) }},
		{"access of another account", func(t *testing.T) error {
			return refused(t, connect.CodePermissionDenied, &connectv1.Refusal{Reason: "ACCESS_OTHER_ACCOUNT"})
		}, func(t *testing.T, err error) { require.ErrorIs(t, err, handoff.ErrAccessOtherAccount) }},
		{"account deleted", func(t *testing.T) error {
			return refused(t, connect.CodeFailedPrecondition, &connectv1.Refusal{Reason: "ACCOUNT_DELETED"})
		}, func(t *testing.T, err error) { require.ErrorIs(t, err, handoff.ErrAccountDeleted) }},
		{"revoked", func(t *testing.T) error {
			return refused(t, connect.CodeFailedPrecondition, &connectv1.Refusal{Reason: "REVOKED"})
		}, func(t *testing.T, err error) { require.ErrorIs(t, err, handoff.ErrGrantRevoked) }},
		{"plan", func(t *testing.T) error {
			return refused(t, connect.CodeFailedPrecondition, &connectv1.Refusal{Reason: "PLAN"})
		}, func(t *testing.T, err error) { require.ErrorIs(t, err, handoff.ErrGrantPlan) }},
		{"grant too old", func(t *testing.T) error {
			return refused(t, connect.CodeFailedPrecondition, &connectv1.Refusal{Reason: "GRANT_TOO_OLD"})
		}, func(t *testing.T, err error) { require.ErrorIs(t, err, handoff.ErrGrantTooOld) }},
		{"grant invalid", func(t *testing.T) error {
			return refused(t, connect.CodeInvalidArgument, &connectv1.Refusal{Reason: "GRANT_INVALID"})
		}, func(t *testing.T, err error) { require.ErrorIs(t, err, handoff.ErrGrantInvalid) }},
		{"another reason", func(t *testing.T) error {
			return refused(t, connect.CodePermissionDenied, &connectv1.Refusal{Reason: "BAD_SIGNATURE"})
		}, func(t *testing.T, err error) {
			require.EqualError(t, err, "the connect service refused the call (permission_denied)")
		}},
		{"no refusal detail", func(t *testing.T) error {
			return refused(t, connect.CodeInternal, nil)
		}, func(t *testing.T, err error) {
			require.EqualError(t, err, "the connect service refused the call (internal)")
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name+"/collect", func(t *testing.T) {
			answer := tc.answer(t)
			s := &setupService{collect: func() (*connectv1.CollectAddressResponse, error) { return nil, answer }}
			_, err := serve(t, s).CollectAddress(context.Background(), connecthandoff.CollectRequest{})
			tc.check(t, err)
		})
		t.Run(tc.name+"/reach", func(t *testing.T) {
			s := &setupService{reach: tc.answer(t)}
			tc.check(t, serve(t, s).ReportReach(context.Background(), connecthandoff.ReachReport{}))
		})
		t.Run(tc.name+"/renew", func(t *testing.T) {
			answer := tc.answer(t)
			s := &setupService{renew: func() (*connectv1.RenewRelayGrantResponse, error) { return nil, answer }}
			_, err := serve(t, s).RenewRelayGrant(context.Background(), connecthandoff.RenewRequest{})
			tc.check(t, err)
		})
	}
}

// The client reports a service it cannot reach as a ConnectRPC error, so a
// dead service reads as refused with code unavailable, as it did before the
// adapter held the mapping.
func TestAServiceThatIsGoneIsUnavailable(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close()
	c := connectrpc.New(nil, url)
	_, err := c.CollectAddress(context.Background(), connecthandoff.CollectRequest{})
	require.ErrorIs(t, err, handoff.ErrUnavailable)
	require.ErrorIs(t, c.ReportReach(context.Background(), connecthandoff.ReachReport{}), handoff.ErrUnavailable)
	_, err = c.RenewRelayGrant(context.Background(), connecthandoff.RenewRequest{})
	require.ErrorIs(t, err, handoff.ErrUnavailable)
}

// RenewRelayGrant sends the signed request with its target and reads the
// new grant; an answer without one is an error.
func TestRenewRelayGrantSendsTheSignedCallAndReadsTheGrant(t *testing.T) {
	s := &setupService{renew: func() (*connectv1.RenewRelayGrantResponse, error) {
		return &connectv1.RenewRelayGrantResponse{RelayGrant: "next"}, nil
	}}
	got, err := serve(t, s).RenewRelayGrant(context.Background(), connecthandoff.RenewRequest{
		RelayGrant: "grant", EnginePublicKey: "key", Time: "at", Signature: "sig",
		Target: setupcode.Address{Host: "db.example.com", Port: 6543, Database: "app", Tenant: "ref"},
	})
	require.NoError(t, err)
	require.Equal(t, "next", got)
	r := s.renewed
	require.Equal(t, []string{"grant", "key", "at", "sig"}, []string{r.GetRelayGrant(), r.GetEnginePublicKey(), r.GetTime(), r.GetSignature()})
	require.Equal(t, []any{"db.example.com", int32(6543), "app", "ref"},
		[]any{r.GetTarget().GetHost(), r.GetTarget().GetPort(), r.GetTarget().GetDatabase(), r.GetTarget().GetTenant()})

	s.renew = func() (*connectv1.RenewRelayGrantResponse, error) { return &connectv1.RenewRelayGrantResponse{}, nil }
	_, err = serve(t, s).RenewRelayGrant(context.Background(), connecthandoff.RenewRequest{})
	require.EqualError(t, err, "the connect service answered without a relay grant")
}
