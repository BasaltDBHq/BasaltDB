// Package bothostspec describes a recognized bot computer (contract/setup.md,
// the bot computer section): a root-only host on which the engine
// runs as root, with all its files under one folder the host keeps across
// a replacement. The types and the port live here; detection is the
// outbound adapter internal/platform/bothost.
package bothostspec

import (
	"errors"
	"fmt"
)

// NotRecognized is the line every strict root refusal adds when no bot
// computer was recognized (init's KEY_ERROR, the engine's ENGINE_AS_ROOT).
const NotRecognized = "this root computer is not a supported bot computer (none recognised)" //nolint:misspell // the contract's wording

// ErrNotRecognized is a computer whose markers do not all hold: no bot
// computer, so every strict root rule applies.
var ErrNotRecognized = errors.New(NotRecognized)

// Host is a recognized bot computer and the folders it states. The zero
// Host is no recognized computer.
type Host struct {
	// Name names the host in messages.
	Name string
	// KeptFolder is the folder the host keeps across a replacement. It is
	// the host's: nothing checks it or the folders above it.
	KeptFolder string
	// Anchor is where the root walk starts: a real folder in KeptFolder,
	// root's, writable by no group and no other.
	Anchor string
	// EngineDir holds the engine's config, state, sockets and key: a real
	// folder in Anchor, root's, mode 0700.
	EngineDir string
	// Binary is the bot's binary in Anchor: the running binary, root's,
	// writable by no group and no other.
	Binary string
}

// Recognized reports whether h is a recognized bot computer.
func (h Host) Recognized() bool { return h.Anchor != "" }

// BotHosts is the port setup, the engine and the CLI recognize a bot
// computer through. Every process asks once at its own start; nothing is
// stored between processes.
type BotHosts interface {
	// Recognize is the recognized computer, or the zero Host and false.
	Recognize() (Host, bool)
}

// FactError is a recognized computer's markers that all hold while one of
// the folders it states does not: the computer is not recognized, and the
// error names the failing fact and its fix.
type FactError struct {
	// Host is the computer's name.
	Host string
	// Path is the folder or file the fact is about.
	Path string
	// Problem says what is wrong with Path.
	Problem string
	// Fix says how to put it right.
	Fix string
	// Missing is a Path that does not exist (init may make it).
	Missing bool
}

func (e *FactError) Error() string {
	return fmt.Sprintf("%s (%s): %s %s; %s", NotRecognized, e.Host, e.Path, e.Problem, e.Fix)
}

// Unwrap makes a FactError an ErrNotRecognized.
func (e *FactError) Unwrap() error { return ErrNotRecognized }
