package handofffiles

import (
	"crypto/x509"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
)

// TrustPins writes the pins of trust.d next to engine.json (the setup
// domain's trust directory adapter).
type TrustPins interface {
	// PinNew writes the pin of cert for host, and refuses when a profile
	// covers host, unless that profile is this very pin.
	PinNew(configPath, host string, cert *x509.Certificate, caOnly bool) (bool, error)
	// Repin replaces the engine's own pin for host, never a profile that is
	// not that pin.
	Repin(configPath, host string, cert *x509.Certificate, caOnly bool) ([]string, error)
}

// SetupFiles are a connect-only agent's files as the hand-off reaches
// them, by path (handoff.Files): its .secret next to the credential file, the
// credential file the person's YES writes, the agent's lock and its entry
// in engine.json.
type SetupFiles struct {
	ConfigPath, Agent, CredFile string
	// Pins is trust.d next to ConfigPath.
	Pins TrustPins
}

func (f SetupFiles) secretPath() string { return config.SecretPath(f.CredFile, f.Agent) }

// CredentialExists reports whether the agent's credential file exists, not
// following a link.
func (f SetupFiles) CredentialExists() (bool, error) {
	_, err := os.Lstat(f.CredFile)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

// Lock takes the agent's .lock.
func (f SetupFiles) Lock() (func(), error) { return config.LockFile(f.CredFile + config.LockSuffix) }

// PendingSetup is the agent's pending setup in engine.json now; false when
// none.
func (f SetupFiles) PendingSetup() (config.Setup, bool, error) {
	agents, err := agentsIn(f.ConfigPath)
	if err != nil {
		return config.Setup{}, false, err
	}
	for _, a := range agents {
		if a.Name == f.Agent && a.Setup != nil {
			return *a.Setup, true, nil
		}
	}
	return config.Setup{}, false, nil
}

// PendingRemoval is the agent's pending removal in engine.json now; false
// when none.
func (f SetupFiles) PendingRemoval() (config.Removal, bool, error) {
	agents, err := agentsIn(f.ConfigPath)
	if err != nil {
		return config.Removal{}, false, err
	}
	for _, a := range agents {
		if a.Name == f.Agent && a.Removal != nil {
			return *a.Removal, true, nil
		}
	}
	return config.Removal{}, false, nil
}

// ReadSecret reads .secret with the credential file's rules: a regular
// file this user owns, mode 0600, not through a link.
func (f SetupFiles) ReadSecret() (string, error) {
	secret, _, err := config.ReadOwnCredential(f.secretPath())
	return secret, err
}

// errCredentialExists: the YES never replaces a credential file.
var errCredentialExists = errors.New("the agent already has a credential file")

// WriteCredential writes the agent's credential file; it refuses to replace
// one that exists.
func (f SetupFiles) WriteCredential(dsn string) error {
	if _, err := os.Lstat(f.CredFile); err == nil {
		return fmt.Errorf("%s: %w", f.CredFile, errCredentialExists)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	return config.WriteFile(f.CredFile, []byte(dsn+"\n"))
}

// RemoveSecret removes .secret; a missing one is not an error.
func (f SetupFiles) RemoveSecret() error {
	err := os.Remove(f.secretPath())
	if err == nil || errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return fmt.Errorf("remove %s: %w", f.secretPath(), err)
}

// ConfirmSetup marks the agent's pending setup id confirmed in engine.json.
func (f SetupFiles) ConfirmSetup(id string) error {
	return f.ConfirmSetupLinking(id, nil)
}

// ConfirmSetupLinking is ConfirmSetup that, in the same write, records link
// as the agent's link when it is not nil, replacing any link there.
func (f SetupFiles) ConfirmSetupLinking(id string, link *config.Link) error {
	return f.change(id, func(a *config.Agent) {
		a.Setup.AwaitingAddress = false
		if link != nil {
			a.Link = link
		}
	})
}

// RefuseSetup marks the agent's pending setup id refused in engine.json.
func (f SetupFiles) RefuseSetup(id string) error {
	return f.change(id, func(a *config.Agent) { a.Setup.AwaitingAddress, a.Setup.Refused = false, true })
}

// MarkAddressInvalid marks the address of the agent's pending setup id
// invalid in engine.json.
func (f SetupFiles) MarkAddressInvalid(id string) error {
	return f.change(id, func(a *config.Agent) { a.Setup.AddressInvalid = true })
}

// change edits the agent's entry while its pending setup is id in
// engine.json; another setup there is a refusal, and nothing is written.
func (f SetupFiles) change(id string, edit func(*config.Agent)) error {
	return updateAgent(f.ConfigPath, f.Agent, func(a *config.Agent) error {
		if a == nil || a.Setup == nil || a.Setup.SetupID != id {
			return fmt.Errorf("engine.json no longer records setup %s for agent %s", id, f.Agent)
		}
		edit(a)
		return nil
	})
}

// agentsIn reads the agents of the engine config at path, not following a
// link. The hand-off's reads all come here; none runs as root.
func agentsIn(path string) ([]config.Agent, error) {
	c, err := config.LoadNoFollow(path)
	if err != nil {
		return nil, err
	}
	return c.Agents, nil
}

// updateAgent edits agent's entry in the engine config at path under the
// config's lock (config.UpdateConfig); edit gets nil when there is none,
// and its error leaves the file as it was. The hand-off's writes all come
// here; none runs as root.
func updateAgent(path, agent string, edit func(*config.Agent) error) error {
	return config.UpdateConfig(path, config.Change{Apply: func(c *config.Config) error {
		i := slices.IndexFunc(c.Agents, func(a config.Agent) bool { return a.Name == agent })
		if i < 0 {
			return edit(nil)
		}
		return edit(&c.Agents[i])
	}})
}

// WritePin writes the pin of top (the chain's top; caOnly: the chain
// alone) for host to trust.d next to engine.json, as basalt
// trust pin does: the person trusted its certificate authority on the
// connect page and the engine's own reading of the chain confirmed it. It
// never replaces trust: when a profile covers host by now, it writes
// nothing, and refuses unless that profile is this very pin.
func (f SetupFiles) WritePin(host string, top *x509.Certificate, caOnly bool) error {
	_, err := f.Pins.PinNew(f.ConfigPath, host, top, caOnly)
	if errors.Is(err, setupcode.ErrCovered) {
		return fmt.Errorf("%w, so the certificate authority trusted on the connect page is not pinned", err)
	}
	return err
}

// RepinSetupFiles are an agent's entry in engine.json and the config's
// trust.d, for a certificateChanged setup (handoff.RepinFiles).
type RepinSetupFiles struct {
	SetupFiles
}

// ReplacePin replaces the engine's own pin for host with top's, as the setup page's
// TRUST fix does: never a profile that is not that pin.
func (f RepinSetupFiles) ReplacePin(host string, top *x509.Certificate, caOnly bool) error {
	_, err := f.Pins.Repin(f.ConfigPath, host, top, caOnly)
	return err
}

// EngineLinks are the links and pending setups of every agent in
// engine.json, as the engine's link loop reaches them (handoff.LinkFiles).
type EngineLinks struct{ ConfigPath string }

// Agents is the agents engine.json configures now.
func (e EngineLinks) Agents() ([]config.Agent, error) { return agentsIn(e.ConfigPath) }

// DropLink deletes agent's link when it is still the one for setup id; any
// other link, or none, is left as it is.
func (e EngineLinks) DropLink(agent, id string) error {
	return updateAgent(e.ConfigPath, agent, func(a *config.Agent) error {
		if a != nil && a.Link != nil && a.Link.SetupID == id {
			a.Link = nil
		}
		return nil
	})
}
