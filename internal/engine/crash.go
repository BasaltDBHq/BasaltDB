package engine

import (
	"errors"
	"fmt"
	"io"
	"path/filepath"
	"runtime"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/bothostspec"
	"github.com/basaltdbhq/basaltdb/internal/core/servicespec"
)

// Crash reports (CONTRACT.md, Crash reports): a panic in a command is
// saved as a scrubbed report on this machine, and nothing is sent anywhere.
// The agent's status tool names the newest one and the link to file it.

// ReportPanic saves the report and prints the one line that names it. When
// nothing can be saved it says so, still without the panic's text, which can
// hold what the command was working on.
func ReportPanic(h Host, t Terminal, w io.Writer, command string, v any, stack []byte) {
	rec, dirs := h.NewRecorder(), crashDirs(h, command)
	// The engine's reports in the default state directory are readable by
	// the person; a bot computer's engine folder is root's alone.
	sharedDir := ""
	if command == engineCommand {
		sharedDir = filepath.Join(config.DefaultStateDir(runtime.GOOS), servicespec.CrashDirName)
	}
	var lastErr error
	for _, dir := range dirs {
		shared := dir == sharedDir
		id, err := rec.SaveIn(dir, shared, servicespec.CrashInput{Command: command, Kind: servicespec.CrashKindPanic, ErrorCode: "INTERNAL", Value: v, Stack: stack})
		// A report written whose older ones could not be deleted is saved.
		if err == nil || errors.Is(err, servicespec.ErrCrashNotPruned) {
			fmt.Fprintf(w, "basalt: crashed; report %s was saved in %s: the agent's status tool names it, with the link to file it on GitHub\n", id, t.TerminalText(dir))
			return
		}
		lastErr = err
	}
	fmt.Fprintf(w, "basalt: crashed, and the crash report could not be saved (%s)\n", t.TerminalText(lastErr.Error()))
}

// UserCrashDir is the person's crash directory on h, "" when h has no
// per-user config directory.
func UserCrashDir(h CrashDirHost) string {
	base, err := h.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(base, config.UserDirName, servicespec.CrashDirName)
}

// BotCrashDirHost is a CrashDirHost that knows the recognized bot computer
// it runs on (contract/setup.md, the bot computer section). A CrashDirHost
// without it has none.
type BotCrashDirHost interface {
	// BotCrashDir is the crash directory in the recognized bot computer's
	// engine folder (BotCrashDir), "" for none.
	BotCrashDir() string
}

// BotCrashDir is where every command saves its crash reports on the
// recognized bot computer host: the crash directory in the engine's state
// folder, the one folder the host keeps across a replacement (root's
// config and the default state directory are reset). It is "" when host
// is not recognized, or when its engine.json is gone (lstat fails): an
// engine folder its removal emptied gets no folder back.
func BotCrashDir(host bothostspec.Host, lstat func(path string) error) string {
	if !host.Recognized() || lstat(host.ConfigPath()) != nil {
		return ""
	}
	return filepath.Join(host.EngineDir, bothostspec.StateDirName, servicespec.CrashDirName)
}

// crashDirs are the directories to try, in order: the engine's state
// directory for the engine, the person's config directory for every other
// command; one that is unknown is left out. On a recognized bot computer
// every command tries its engine folder's first (BotCrashDir).
func crashDirs(h CrashDirHost, command string) []string {
	user, state := UserCrashDir(h), filepath.Join(config.DefaultStateDir(runtime.GOOS), servicespec.CrashDirName)
	dirs := []string{user, state}
	if command == "engine" {
		dirs = []string{state, user}
	}
	if b, ok := h.(BotCrashDirHost); ok {
		dirs = append([]string{b.BotCrashDir()}, dirs...)
	}
	var out []string
	for _, d := range dirs {
		if d != "" {
			out = append(out, d)
		}
	}
	return out
}
