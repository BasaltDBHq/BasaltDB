package bothostspec_test

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/bothostspec"
)

func TestZeroHostIsNotRecognized(t *testing.T) {
	require.False(t, bothostspec.Host{}.Recognized())
	require.False(t, bothostspec.Host{Name: "Bot", EngineDir: "/x"}.Recognized())
}

func TestFactErrorIsNotRecognized(t *testing.T) {
	err := error(&bothostspec.FactError{Host: "Bot", Path: "/a", Problem: "is writable by group or others", Fix: "chmod go-w /a"})
	require.ErrorIs(t, err, bothostspec.ErrNotRecognized)
	var fe *bothostspec.FactError
	require.True(t, errors.As(err, &fe))
	require.Contains(t, err.Error(), bothostspec.NotRecognized)
	require.Contains(t, err.Error(), "/a is writable by group or others; chmod go-w /a")
}

func TestHostConfigPathIsInTheEngineFolder(t *testing.T) {
	h := bothostspec.Host{Anchor: "/kept/basalt", EngineDir: "/kept/basalt/basalt-engine"}
	require.Equal(t, "/kept/basalt/basalt-engine/engine.json", h.ConfigPath())
}
