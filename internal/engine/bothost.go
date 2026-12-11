package engine

import (
	"fmt"
	"path/filepath"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/bothostspec"
)

// StrictRoot reports whether every strict root rule applies to a process
// running as euid on host (contract/setup.md, the bot computer section):
// root on a computer that is not a recognized bot computer. Root on a
// recognized one, and every other user, is not strict root. A zero host is
// no recognized computer, so a caller that forgets to ask stays strict.
func StrictRoot(euid int, host bothostspec.Host) bool {
	return euid == 0 && !host.Recognized()
}

// InBotEngineDir refuses, for a root engine on a recognized bot computer,
// a config that is not the one in the engine folder, or that names a state
// directory, a socket directory or an agent's store.credentialFile outside
// that folder (contract/setup.md, the bot computer section, Layout): the
// hand-off files root writes by path then stay in the root-only folder.
// It checks nothing for any other process, which keeps today's rules.
func InBotEngineDir(euid int, host bothostspec.Host, configPath string, cfg config.Config, goos string) error {
	if euid != 0 || !host.Recognized() {
		return nil
	}
	engineDir := filepath.Clean(host.EngineDir)
	got, err := filepath.Abs(configPath)
	if err != nil {
		return err
	}
	if got != filepath.Clean(host.ConfigPath()) {
		return fmt.Errorf("the config %s is not %s; on this bot computer a root engine serves only the config in its engine folder %s",
			configPath, host.ConfigPath(), engineDir)
	}
	type named struct{ field, path string }
	paths := []named{{"stateDir", cfg.StateDirFor(goos)}, {"socketDir", cfg.SocketDir}}
	for _, a := range cfg.Agents {
		if a.Store.CredentialFile != "" {
			paths = append(paths, named{"store.credentialFile of agent " + a.Name, a.Store.CredentialFile})
		}
	}
	for _, d := range paths {
		if !inDir(engineDir, d.path) {
			return fmt.Errorf("%s names %s %s, outside the engine folder %s; on this bot computer the engine keeps it there. Fix %s in the config",
				configPath, d.field, d.path, engineDir, d.field)
		}
	}
	return nil
}

// inDir reports whether path, made absolute, is dir or below it.
func inDir(dir, path string) bool {
	abs, err := filepath.Abs(path)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(dir, abs)
	return err == nil && filepath.IsLocal(rel)
}
