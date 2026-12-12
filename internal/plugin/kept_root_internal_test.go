package plugin

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"
)

// A root engine refuses a local plugin everywhere. Only on a recognized
// bot computer, where it runs as root by design, does the refusal leave
// out basalt service install and say local plugins stay off there.
func TestEngineIsRootText(t *testing.T) {
	t.Parallel()
	var pe *PersonError
	require.True(t, errors.As(engineIsRoot(false), &pe))
	require.Equal(t, reasonEngineIsRoot, pe.Reason)
	require.Contains(t, pe.Message, "basalt service install")

	require.True(t, errors.As(engineIsRoot(true), &pe))
	require.Equal(t, CodePluginRefused, pe.Code)
	require.Equal(t, reasonEngineIsRoot, pe.Reason)
	require.NotContains(t, pe.Message, "service install")
	require.Contains(t, pe.Message, "local plugins stay off")
	require.Contains(t, pe.Message, "nothing was written")
	require.Contains(t, pe.Message, "remote plugin")
}

func TestKeptPluginsOnBotComputer(t *testing.T) {
	t.Parallel()
	require.False(t, (&KeptPlugins{}).onBotComputer(), "no port: no bot computer")
	require.False(t, (&KeptPlugins{ports: Ports{BotComputer: func() bool { return false }}}).onBotComputer())
	require.True(t, (&KeptPlugins{ports: Ports{BotComputer: func() bool { return true }}}).onBotComputer())
}
