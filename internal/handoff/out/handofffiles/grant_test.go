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
	f := GrantFile{Dir: dir, Agent: "bot"}
	other := GrantFile{Dir: dir, Agent: "other_bot"}
	got, err := f.Load()
	require.NoError(t, err)
	require.Empty(t, got)
	require.NoError(t, f.Remove(), "removing no file is no error")

	require.NoError(t, f.Save("a.b.c"))
	fi, err := os.Stat(filepath.Join(dir, "bot.relay-grant.json"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	got, err = f.Load()
	require.NoError(t, err)
	require.Equal(t, "a.b.c", got)
	got, err = other.Load()
	require.NoError(t, err)
	require.Empty(t, got, "each agent has its own grant")

	require.NoError(t, os.WriteFile(filepath.Join(dir, "bot.relay-grant.json"), []byte(`{"grant":"x","host":"y"}`), 0o600))
	_, err = f.Load()
	require.Error(t, err)

	require.NoError(t, f.Remove())
	_, err = os.Stat(filepath.Join(dir, "bot.relay-grant.json"))
	require.ErrorIs(t, err, os.ErrNotExist)
}

// The refused logins are kept as given, in a 0600 file next to the grant;
// no file is none, and saving none removes it.
func TestRefusedLoginFile(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "state")
	f := RefusedLoginFile{Dir: dir, Agent: "bot"}
	got, err := f.Load()
	require.NoError(t, err)
	require.Empty(t, got)
	require.NoError(t, f.Save([]string{"aa", "bb"}))
	fi, err := os.Stat(filepath.Join(dir, "bot.relay-refused.json"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	got, err = f.Load()
	require.NoError(t, err)
	require.Equal(t, []string{"aa", "bb"}, got)
	got, err = RefusedLoginFile{Dir: dir, Agent: "other_bot"}.Load()
	require.NoError(t, err)
	require.Empty(t, got, "each agent has its own")
	require.NoError(t, f.Save(nil))
	_, err = os.Stat(filepath.Join(dir, "bot.relay-refused.json"))
	require.ErrorIs(t, err, os.ErrNotExist)
}
