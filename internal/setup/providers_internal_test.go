package setup

import (
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
	"github.com/basaltdbhq/basaltdb/internal/platform/provider/supabase"
)

// testProviders are the providers the engine knows, as internal/app gives
// them: the fixtures' Supabase strings read through them.
var testProviders = setupcode.Providers{supabase.Provider{}}
