package handofffiles

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// The grant is kept as given, in a 0600 file; no file is no grant, and a
// file that is not a stored grant is refused.
func TestGrantFile(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "state")
	f := GrantFile{Dir: dir}
	got, err := f.Load()
	require.NoError(t, err)
	require.Empty(t, got)
	require.NoError(t, f.Remove(), "removing no file is no error")

	require.NoError(t, f.Save("a.b.c"))
	fi, err := os.Stat(filepath.Join(dir, GrantFileName))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	got, err = f.Load()
	require.NoError(t, err)
	require.Equal(t, "a.b.c", got)

	require.NoError(t, os.WriteFile(filepath.Join(dir, GrantFileName), []byte(`{"grant":"x","host":"y"}`), 0o600))
	_, err = f.Load()
	require.Error(t, err)

	require.NoError(t, f.Remove())
	_, err = os.Stat(filepath.Join(dir, GrantFileName))
	require.ErrorIs(t, err, os.ErrNotExist)
}
