package setup

import "github.com/basaltdbhq/basaltdb/internal/handoff"

// ControlPlane is the control plane the engine module was built for: the
// portal's origin, the connect service's URL and audience, the database
// relay hosts, the passkey relying party, the portal's content security
// policies by page and the Vault's URL. Its JSON names are the fields of
// the control plane's discovery document. The profile is chosen when the
// module is built, never at run time: no tag is production, -tags staging
// and -tags local their own, so a service built with the same tag as the
// engine trusts the same hosts.
type ControlPlane = handoff.ControlPlane

// CurrentControlPlane returns a copy of the control plane the engine
// module was built for.
func CurrentControlPlane() ControlPlane { return handoff.CurrentControlPlane() }
