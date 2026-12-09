//go:build unix

package bothost

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOSFactsReadFileRefusesALink(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "os-release")
	require.NoError(t, os.WriteFile(file, []byte("IMAGE_ID=x\n"), 0o600))
	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(file, link))
	dangling := filepath.Join(dir, "dangling")
	require.NoError(t, os.Symlink(filepath.Join(dir, "gone"), dangling))

	data, err := osFacts{}.ReadFile(file)
	require.NoError(t, err)
	require.Equal(t, "IMAGE_ID=x\n", string(data))

	for _, p := range []string{link, dangling} {
		_, err = osFacts{}.ReadFile(p)
		require.Error(t, err, p)
		require.NotErrorIs(t, err, fs.ErrNotExist, "a link is not missing, so it never falls back")
	}
	_, err = osFacts{}.ReadFile(filepath.Join(dir, "none"))
	require.ErrorIs(t, err, fs.ErrNotExist)
	_, err = osFacts{}.ReadFile(dir)
	require.Error(t, err)
}

func TestOSFactsLstatDoesNotFollow(t *testing.T) {
	dir := t.TempDir()
	link := filepath.Join(dir, "link")
	require.NoError(t, os.Symlink(dir, link))
	st, err := osFacts{}.Lstat(link)
	require.NoError(t, err)
	require.NotZero(t, st.Mode&fs.ModeSymlink)
	st, err = osFacts{}.Lstat(dir)
	require.NoError(t, err)
	require.True(t, st.Mode.IsDir())
	require.Equal(t, uint32(os.Getuid()), st.UID)
	require.NotZero(t, st.Ino)
}

func TestNewIsNotRecognizedHere(t *testing.T) {
	// The test runs as a normal user (or off Linux): never Muse.
	if os.Geteuid() == 0 {
		t.Skip("runs as root")
	}
	_, ok := New().Recognize()
	require.False(t, ok)
}
