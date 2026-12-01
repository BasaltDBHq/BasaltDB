package handofffiles

import (
	"crypto/sha256"
	"encoding/hex"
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

// The .pending refusal is its own list: clearing the gate's list keeps it,
// and clearing it keeps the gate's.
func TestPendingRefusalsAreTheirOwnList(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "state")
	f := RefusedLoginFile{Dir: dir, Agent: "bot"}
	p := PendingRefusals{File: f}
	require.NoError(t, f.Save([]string{"aa"}))
	require.NoError(t, p.SetRefused("pp"))
	require.NoError(t, f.Save(nil))
	got, err := p.Refused()
	require.NoError(t, err)
	require.Equal(t, "pp", got, "a successful login does not clear the .pending refusal")
	require.NoError(t, f.Save([]string{"bb"}))
	require.NoError(t, p.SetRefused(""))
	keys, err := f.Load()
	require.NoError(t, err)
	require.Equal(t, []string{"bb"}, keys)
}

// Sum is HMAC-SHA256 under the engine's own random key, made once, 0600,
// and the same for every agent of the engine; another engine's state
// directory gives another hash.
func TestRefusedLoginSumIsKeyed(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "state")
	a, err := RefusedLoginFile{Dir: dir, Agent: "bot"}.Sum([]byte("x"))
	require.NoError(t, err)
	fi, err := os.Stat(filepath.Join(dir, LoginKeyFile))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	b, err := RefusedLoginFile{Dir: dir, Agent: "other_bot"}.Sum([]byte("x"))
	require.NoError(t, err)
	require.Equal(t, a, b)
	plain := sha256.Sum256([]byte("x"))
	require.NotEqual(t, hex.EncodeToString(plain[:]), a, "not an unsalted hash")
	c, err := RefusedLoginFile{Dir: filepath.Join(t.TempDir(), "state"), Agent: "bot"}.Sum([]byte("x"))
	require.NoError(t, err)
	require.NotEqual(t, a, c, "another engine's key")
}
