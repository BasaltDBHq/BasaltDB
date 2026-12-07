package handofffiles

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/relaygrant"
)

// The grant is kept as given, in a 0600 file; no file is no grant, and a
// file that is not a stored grant is refused.
func TestGrantFile(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "state")
	f := GrantFile{Dir: dir, Agent: "bot"}
	other := GrantFile{Dir: dir, Agent: "other_bot"}
	read := func(g GrantFile) relaygrant.Stored {
		t.Helper()
		s, err := g.Load()
		require.NoError(t, err)
		return s
	}
	raw := func() string {
		t.Helper()
		b, err := os.ReadFile(filepath.Join(dir, "bot.relay-grant.json"))
		require.NoError(t, err)
		return string(b)
	}
	require.Equal(t, relaygrant.Stored{}, read(f))
	require.NoError(t, f.Remove(), "removing no file is no error")

	require.NoError(t, f.Save(relaygrant.Stored{Token: "a.b.c"}))
	fi, err := os.Stat(filepath.Join(dir, "bot.relay-grant.json"))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), fi.Mode().Perm())
	require.Equal(t, relaygrant.Stored{Token: "a.b.c"}, read(f))
	require.JSONEq(t, `{"grant":"a.b.c"}`, raw(), "no refused field while none is kept")
	require.Empty(t, read(other).Token, "each agent has its own grant")

	// A renewal refused because the access ended is kept beside the grant.
	require.NoError(t, f.Save(relaygrant.Stored{Token: "a.b.c", Refused: "REVOKED"}))
	require.JSONEq(t, `{"grant":"a.b.c","refused":"REVOKED"}`, raw())
	require.Equal(t, relaygrant.Stored{Token: "a.b.c", Refused: "REVOKED"}, read(f))

	// An unlinked grant leaves its database in its place.
	u := relaygrant.Stored{Unlinked: &relaygrant.Unlinked{Host: "db.example.com", Port: 5432}}
	require.NoError(t, f.Save(u))
	require.JSONEq(t, `{"grant":"","unlinked":{"host":"db.example.com","port":5432}}`, raw())
	require.Equal(t, u, read(f))

	// A relay grant on the direct path keeps its path, and an unlinked
	// relay grant what status needs.
	d := relaygrant.Stored{Token: "a.b.c", Path: "DIRECT"}
	require.NoError(t, f.Save(d))
	require.JSONEq(t, `{"grant":"a.b.c","path":"DIRECT"}`, raw())
	require.Equal(t, d, read(f))
	r := relaygrant.Stored{Unlinked: &relaygrant.Unlinked{Host: "db.example.com", Port: 5432, Relay: true, WebOnly: true, Reason: "GRANT_TOO_OLD"}}
	require.NoError(t, f.Save(r))
	require.JSONEq(t, `{"grant":"","unlinked":{"host":"db.example.com","port":5432,"relay":true,"webOnly":true,"reason":"GRANT_TOO_OLD"}}`, raw())
	require.Equal(t, r, read(f))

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

// Two agents' first logins race to make the key: both end with one key,
// and a refusal hashed by one matches the other's hash. Once read, the key
// is the process's for the run: a key file deleted or replaced meanwhile
// does not change it. Making a key never replaces one another process made
// first.
func TestRefusedLoginKeyIsMadeOnce(t *testing.T) {
	t.Parallel()
	dir := filepath.Join(t.TempDir(), "state")
	sums := make([]string, 8)
	var wg sync.WaitGroup
	for i := range sums {
		wg.Go(func() {
			sums[i], _ = RefusedLoginFile{Dir: dir, Agent: "bot" + strconv.Itoa(i%2)}.Sum([]byte("refused"))
		})
	}
	wg.Wait()
	for _, s := range sums {
		require.Equal(t, sums[0], s)
	}
	require.NoError(t, os.Remove(filepath.Join(dir, LoginKeyFile)))
	again, err := RefusedLoginFile{Dir: dir, Agent: "bot0"}.Sum([]byte("refused"))
	require.NoError(t, err)
	require.Equal(t, sums[0], again, "the run keeps its key")

	other := filepath.Join(t.TempDir(), "state")
	first, err := makeLoginKey(other, filepath.Join(other, LoginKeyFile))
	require.NoError(t, err)
	second, err := makeLoginKey(other, filepath.Join(other, LoginKeyFile))
	require.NoError(t, err)
	require.Equal(t, first, second, "the second maker reads the first's key")
	left, err := filepath.Glob(filepath.Join(other, ".relay-login-*"))
	require.NoError(t, err)
	require.Empty(t, left, "no temporary file is left")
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

// A key that cannot be made falls back to the in-memory hash for the run,
// with one warning: a later successful make does not switch hashes, so a
// refusal recorded under the fallback keeps matching. Not parallel: it
// swaps the warning hook.
func TestRefusedLoginKeylessStaysForTheRun(t *testing.T) {
	var warned []string
	was := warnKeyless
	warnKeyless = func(path string, _ error) { warned = append(warned, path) }
	t.Cleanup(func() { warnKeyless = was })

	root := t.TempDir()
	blocker := filepath.Join(root, "blocked")
	require.NoError(t, os.WriteFile(blocker, []byte("a file, not a directory"), 0o600))
	dir := filepath.Join(blocker, "state")
	f := RefusedLoginFile{Dir: dir, Agent: "bot"}

	_, err := f.Sum([]byte("x"))
	require.Error(t, err)
	require.Len(t, warned, 1)

	// The state directory becomes usable.
	require.NoError(t, os.Remove(blocker))
	_, err = RefusedLoginFile{Dir: dir, Agent: "other_bot"}.Sum([]byte("x"))
	require.Error(t, err, "the run keeps the in-memory fallback")
	_, err = f.Sum([]byte("y"))
	require.Error(t, err)
	require.Len(t, warned, 1, "one warning per run and state directory")
	require.NoFileExists(t, filepath.Join(dir, LoginKeyFile), "nothing is written once fallen back")
}

// A corrupt key file is never overwritten: the run falls back, with one
// warning.
func TestRefusedLoginCorruptKeyFallsBackOnce(t *testing.T) {
	var warned int
	was := warnKeyless
	warnKeyless = func(string, error) { warned++ }
	t.Cleanup(func() { warnKeyless = was })

	dir := t.TempDir()
	path := filepath.Join(dir, LoginKeyFile)
	require.NoError(t, os.WriteFile(path, []byte("not a key\n"), 0o600))
	for range 3 {
		_, err := RefusedLoginFile{Dir: dir, Agent: "bot"}.Sum([]byte("x"))
		require.Error(t, err)
	}
	require.Equal(t, 1, warned)
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "not a key\n", string(raw))
}
