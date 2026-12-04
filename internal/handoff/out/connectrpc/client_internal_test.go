package connectrpc

import (
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The engine's own client pings a pooled connection that went silent, so a
// dead one is dropped instead of timing out every later call.
func TestDefaultClientPingsSilentConnections(t *testing.T) {
	t.Parallel()
	c := defaultClient()
	require.Equal(t, requestTimeout, c.Timeout)
	tr, ok := c.Transport.(*http.Transport)
	require.True(t, ok)
	require.NotNil(t, tr.HTTP2)
	require.Equal(t, 15*time.Second, tr.HTTP2.SendPingTimeout)
	require.Equal(t, 15*time.Second, tr.HTTP2.PingTimeout)
}
