package setup_test

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/pkg/setup"
)

// The contract's test vector for the setup fingerprint's two forms
// (contract/connect-accounts.md, Signing in). web/lib/connect.test.mjs
// checks the same vector.
const (
	fingerprintDisplay   = "734b aaea 804e 1065 4148"
	fingerprintCanonical = "734baaea804e10654148"
)

// Canonical and Display turn either form into the other, and refuse
// anything that is not a setup fingerprint.
func TestFingerprintForms(t *testing.T) {
	t.Parallel()
	require.Equal(t, fingerprintCanonical, setup.Canonical(fingerprintDisplay))
	require.Equal(t, fingerprintCanonical, setup.Canonical(fingerprintCanonical))
	require.Equal(t, fingerprintDisplay, setup.Display(fingerprintCanonical))
	require.Equal(t, fingerprintDisplay, setup.Display(fingerprintDisplay))
	for _, bad := range []string{"", "734B AAEA 804E 1065 4148", "734baaea804e1065414", "734baaea804e106541480", "734b-aaea-804e-1065-4148", "734baaea804e1065414g"} {
		require.Empty(t, setup.Canonical(bad), bad)
		require.Empty(t, setup.Display(bad), bad)
	}
}
