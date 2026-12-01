package setupbackend

import (
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
	"github.com/basaltdbhq/basaltdb/internal/platform/provider/supabase"
)

// Providers are the providers of a database's tenant the engine knows
// (setupcode.Providers). internal/app hands them to every service that
// reads or names a tenant; pkg/setup builds the same for its callers.
func Providers() setupcode.Providers { return setupcode.Providers{supabase.Provider{}} }
