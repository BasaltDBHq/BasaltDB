package bothost

import (
	"io/fs"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/bothostspec"
)

// A process's host is decided at its first ask; only a passing Check
// changes it, and a recognized host stays recognized.
func TestProcessHost(t *testing.T) {
	t.Parallel()
	f := museFacts()
	delete(f.stats, testEngineDir)
	p := NewProcess(Muse{Facts: f})
	require.False(t, p.Host().Recognized(), "no engine folder yet")
	require.Empty(t, p.EngineConfig())

	f.stats[testEngineDir] = Stat{Mode: fs.ModeDir | 0o700}
	require.False(t, p.Host().Recognized(), "decided at the first ask")
	h, err := p.Check()
	require.NoError(t, err)
	require.Equal(t, h, p.Host())
	require.Equal(t, testEngineDir+"/engine.json", p.EngineConfig())

	f.exe = Stat{Dev: 1, Ino: 1}
	_, err = p.Check()
	require.ErrorIs(t, err, bothostspec.ErrNotRecognized)
	require.True(t, p.Host().Recognized(), "a later failing check does not take it back")
}
