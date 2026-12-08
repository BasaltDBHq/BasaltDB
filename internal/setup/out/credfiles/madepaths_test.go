package credfiles_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/setup/out/credfiles"
)

func TestMissingPathsAndRemoveMade(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	sub := filepath.Join(dir, "a")
	file := filepath.Join(sub, "f")
	require.Equal(t, []string{file, sub}, credfiles.MissingPaths([]string{file, sub}))
	require.NoError(t, os.Mkdir(sub, 0o700))
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	require.Equal(t, []string{filepath.Join(dir, "b")}, credfiles.MissingPaths([]string{file, sub, filepath.Join(dir, "b")}))

	// The directory goes only after the file; a non-empty one stays.
	credfiles.RemoveMade([]string{sub})
	_, err := os.Lstat(sub)
	require.NoError(t, err)
	credfiles.RemoveMade([]string{file, sub})
	_, err = os.Lstat(sub)
	require.ErrorIs(t, err, os.ErrNotExist)
}
