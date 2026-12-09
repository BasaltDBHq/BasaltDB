package handoff

import (
	"context"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/action"
	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
)

// fakeOwn is the agent's pool: its guard version, whether the setup is
// recorded, or the store's error.
type fakeOwn struct {
	version  int
	recorded bool
	err      error
}

func (o fakeOwn) GuardVersion(context.Context) (int, error) { return o.version, o.err }
func (o fakeOwn) SetupRecorded(context.Context, uuid.UUID) (bool, error) {
	return o.recorded, o.err
}

// fakePending is the .pending login, counting its calls.
type fakePending struct {
	recorded, has bool
	version       int
	err           error
	calls         *int
}

func (p fakePending) PendingAccess(context.Context, uuid.UUID) (bool, bool, int, error) {
	*p.calls++
	return p.recorded, p.has, p.version, p.err
}

var (
	errRefusedCredential = &action.StoreError{Code: action.CodeUnavailable, Reason: action.ReasonCredentialRejected, Message: "the database refused the login"}
	errUnreachableDB     = &action.StoreError{Code: action.CodeUnavailable, Reason: action.ReasonDatabaseUnreachable, Message: "the database relay does not answer"}
)

// The engine's own credential is read first; the .pending one only when the
// database refuses it (the relay's order), and an unreachable database is
// the store's tool error, with no .pending login.
func TestAccessCheckOwnCredentialFirst(t *testing.T) {
	t.Parallel()
	id := uuid.Must(uuid.NewV7()).String()
	cases := []struct {
		name         string
		own          fakeOwn
		pending      fakePending
		want         AccessAnswer
		wantErr      string
		pendingCalls int
	}{
		{name: "own logs in", own: fakeOwn{version: 14, recorded: true}, want: AccessAnswer{Login: AccessOwn, GuardVersion: 14, SetupRecorded: true}},
		{
			name: "own refused, pending logs in", own: fakeOwn{err: errRefusedCredential},
			pending: fakePending{recorded: true, has: true, version: 13}, pendingCalls: 1,
			want: AccessAnswer{Login: AccessPending, GuardVersion: 13, SetupRecorded: true},
		},
		{name: "both refused", own: fakeOwn{err: errRefusedCredential}, pendingCalls: 1, want: AccessAnswer{Login: AccessRefused}},
		{name: "unreachable", own: fakeOwn{err: errUnreachableDB}, wantErr: "the database relay does not answer"},
		{
			name: "pending login fails", own: fakeOwn{err: errRefusedCredential},
			pending: fakePending{err: &action.StoreError{Code: action.CodeUnavailable, Reason: action.ReasonDatabaseUnreachable, Message: "relay closed"}}, pendingCalls: 1, wantErr: "relay closed",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			calls := 0
			tc.pending.calls = &calls
			got, err := AccessCheck{Own: tc.own, Pending: tc.pending}.Check(context.Background(), id)
			require.Equal(t, tc.pendingCalls, calls)
			if tc.wantErr != "" {
				var te *toolresult.ToolError
				require.ErrorAs(t, err, &te, "the tool error the socket answers with")
				require.Contains(t, te.Message, tc.wantErr)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

// With no pending setup no setup is read, and a setup id that is not a UUID
// is refused before any login.
func TestAccessCheckSetupID(t *testing.T) {
	t.Parallel()
	got, err := AccessCheck{Own: fakeOwn{version: 14, recorded: true}}.Check(context.Background(), "")
	require.NoError(t, err)
	require.Equal(t, AccessAnswer{Login: AccessOwn, GuardVersion: 14}, got)
	_, err = AccessCheck{Own: fakeOwn{version: 14}}.Check(context.Background(), "not-a-uuid")
	require.Error(t, err)
}
