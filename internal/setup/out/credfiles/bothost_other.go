//go:build !unix

package credfiles

import "github.com/basaltdbhq/basaltdb/internal/core/bothostspec"

// RepairBotHost: see errRemoteUnsupported.
func RepairBotHost(bothostspec.FactError) error { return errRemoteUnsupported }
