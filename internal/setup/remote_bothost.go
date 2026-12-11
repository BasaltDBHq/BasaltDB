package setup

import (
	"errors"
	"fmt"
	"io"

	"github.com/basaltdbhq/basaltdb/internal/core/bothostspec"
)

// A root basalt init --remote on a recognized bot computer
// (contract/setup.md, the bot computer section): before it reads anything,
// init asks whether this computer is one. A fresh one is not yet: the
// engine folder is init's to make. init also removes group and other write
// from the anchor, bin/ and the binary, and says so; every other failing
// fact ends the run, naming the fact and its fix. A computer whose markers
// do not hold is no bot computer: every strict root rule applies, as on any
// root computer.

// maxBotHostRepairs bounds the check and repair rounds: one per fact init
// repairs (the anchor, bin/, the binary, the engine folder), and one more.
const maxBotHostRepairs = 5

// RecognizeBotHost is the recognized bot computer a root run is on, after
// init's own repairs, or the zero Host when the computer's markers do not
// hold. makeEngineDir makes a missing engine folder (a setup); without it,
// a missing engine folder is ErrNothingToRemove (a removal, which has
// nothing to remove without one). Each repair is said on
// notes. A fact init does not repair is an error naming it and its fix.
func RecognizeBotHost(h RemoteHost, notes io.Writer, makeEngineDir bool) (bothostspec.Host, error) {
	for range maxBotHostRepairs {
		host, err := h.CheckBotHost()
		var fe *bothostspec.FactError
		switch {
		case err == nil:
			return host, nil
		case !errors.As(err, &fe):
			return bothostspec.Host{}, nil
		case fe.Repair == bothostspec.RepairMakeEngineDir && !makeEngineDir:
			// A removal on a computer with no engine folder: BasaltDB was
			// never set up here.
			return bothostspec.Host{}, ErrNothingToRemove
		case fe.Repair == bothostspec.RepairNone:
			return bothostspec.Host{}, NotBotHost(fe)
		}
		if rerr := h.RepairBotHost(*fe); rerr != nil {
			return bothostspec.Host{}, NotBotHost(fmt.Errorf("%w (basalt init could not change it: %w)", fe, rerr))
		}
		if fe.Repair == bothostspec.RepairGroupOtherWrite {
			fmt.Fprintf(notes, "basalt: %s %s; removed that write (chmod go-w), so only root can change it\n", fe.Path, fe.Problem)
		}
	}
	return bothostspec.Host{}, NotBotHost(errors.New("the bot computer's folders keep changing; run basalt init --remote again"))
}

// NotBotHost is init's refusal on a computer whose bot computer markers
// hold while a folder it states fails: the engine's key cannot be made,
// so the agent's status tool shows KEY_ERROR.
func NotBotHost(err error) error {
	return fmt.Errorf("%w; the agent's status tool shows KEY_ERROR", err)
}
