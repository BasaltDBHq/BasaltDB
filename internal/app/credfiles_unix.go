//go:build unix

package app

import (
	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/handoff"
	"github.com/basaltdbhq/basaltdb/internal/handoff/out/handofffiles"
)

// openRootFiles opens the files of agent for a root engine
// (handofffiles.RootFiles): credFile must be the computed agents/<agent>.url
// (handoff.RootCredentialPath). anchor is a recognized bot computer's,
// where the walk starts ("" walks from /); link keeps a setup the finisher
// clears as the agent's link (nil keeps none).
func openRootFiles(anchor, configPath, agent, credFile string, link func(config.Setup) *config.Link) (handoff.AgentFiles, error) {
	path, err := handoff.RootCredentialPath(configPath, agent, credFile)
	if err != nil {
		return nil, err
	}
	files, err := handofffiles.OpenRootFiles(anchor, configPath, path)
	if err != nil {
		return nil, err
	}
	files.Link = link
	return files, nil
}
