package connecttest

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/basaltdbhq/basaltdb/pkg/setup"
)

// TestSummaryCarriesTheNetwork: DescribeSetup's summary names the code's
// network as the page reads it (summary.network), WEB_ONLY for a web-only
// code and absent for any other.
func TestSummaryCarriesTheNetwork(t *testing.T) {
	wire := func(d setup.Description) map[string]any {
		raw, err := protojson.Marshal(summary(d))
		require.NoError(t, err)
		var out map[string]any
		require.NoError(t, json.Unmarshal(raw, &out))
		return out
	}

	webOnly := summary(setup.Description{SetupID: "s1", Network: "WEB_ONLY"})
	require.Equal(t, "WEB_ONLY", webOnly.GetNetwork())
	require.Equal(t, "WEB_ONLY", wire(setup.Description{SetupID: "s1", Network: "WEB_ONLY"})["network"])

	other := wire(setup.Description{SetupID: "s2"})
	require.NotContains(t, other, "network")
}
