package app

import (
	"log/slog"
	"os"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/engine"
)

// A run under a lock its caller holds (an in-process reload) makes the
// engine's own folders again, as a run that takes the lock does: a
// computer's update may have dropped them while the engine ran.
func TestRunUnderAHeldLockMakesTheFoldersAgain(t *testing.T) {
	t.Parallel()
	_, cfg := lockRig(t)
	log := slog.New(slog.DiscardHandler)
	held, err := takeEngineLock(cfg, log)
	require.NoError(t, err)
	defer held.Release()
	state := cfg.StateDirFor(runtime.GOOS)
	require.NoError(t, os.RemoveAll(state))

	release, err := runLock(cfg, held, log)
	require.NoError(t, err)
	release()
	fi, err := os.Stat(state)
	require.NoError(t, err, "the state folder is made again")
	require.Equal(t, os.FileMode(engine.StateDirMode), fi.Mode().Perm())
	_, err = os.Stat(engine.LockPath(cfg.SocketDir))
	require.NoError(t, err, "the held lock is untouched")
}
