//go:build unix

package binwatch_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/engine/out/binwatch"
)

func script(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o700))
	return p
}

func TestTheProbeRunsTheBinaryAndReadsItsVersion(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	v, err := binwatch.OS{}.Probe(ctx, script(t, dir, "good", `[ "$1" = version ] && [ "$BASALT_UPDATE_CHECK" = off ] && echo "basalt 0.0.2"`))
	require.NoError(t, err)
	require.Equal(t, "0.0.2", v)

	_, err = binwatch.OS{}.Probe(ctx, script(t, dir, "other", `echo "something else"`))
	require.ErrorContains(t, err, "basalt version")
	_, err = binwatch.OS{}.Probe(ctx, script(t, dir, "fails", `exit 3`))
	require.Error(t, err)
	_, err = binwatch.OS{}.Probe(ctx, filepath.Join(dir, "missing"))
	require.Error(t, err)
}

func TestStatTellsAReplacedFileFromTheSameOne(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	p := script(t, dir, "basalt", "echo one")
	first, err := binwatch.OS{}.Stat(p)
	require.NoError(t, err)
	again, err := binwatch.OS{}.Stat(p)
	require.NoError(t, err)
	require.Equal(t, first, again)

	// An installer writes the new file beside it and renames it over.
	next := script(t, dir, "basalt.new", "echo two")
	require.NoError(t, os.Rename(next, p))
	replaced, err := binwatch.OS{}.Stat(p)
	require.NoError(t, err)
	require.NotEqual(t, first, replaced)
}

// With an anchor the root-only check of a binary below it walks from the
// anchor: the folders above it are not checked, and the error names the
// anchor. Without one it walks from /, as basalt service install's.
func TestTrustedWalksFromTheAnchor(t *testing.T) {
	t.Parallel()
	if os.Geteuid() == 0 {
		t.Skip("the files are root's: both walks may pass")
	}
	anchor := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(anchor, "bin"), 0o755))
	bin := script(t, filepath.Join(anchor, "bin"), "basalt", "true")

	err := binwatch.OS{Anchor: anchor}.Trusted(bin)
	require.ErrorContains(t, err, bin+" is owned by uid", "the binary is the test user's")
	require.ErrorContains(t, err, "any folder up to "+anchor)

	err = binwatch.OS{}.Trusted(bin)
	require.Error(t, err)
	require.NotContains(t, err.Error(), "any folder up to")
}
