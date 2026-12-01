package app

import (
	"context"
	"log/slog"

	"github.com/basaltdbhq/basaltdb/internal/app/setupbackend"
	"github.com/basaltdbhq/basaltdb/internal/approval/in/approvalpage"
	"github.com/basaltdbhq/basaltdb/internal/platform/pageserver"
	"github.com/basaltdbhq/basaltdb/internal/platform/vault"
	"github.com/basaltdbhq/basaltdb/internal/plugin/in/pluginpage"
	"github.com/basaltdbhq/basaltdb/internal/revert/in/revertpage"
	"github.com/basaltdbhq/basaltdb/internal/setup"
	"github.com/basaltdbhq/basaltdb/internal/setup/in/setuppage"
)

// newPages is the pages for origin with every page's handlers mounted: the
// approval, revert and plugin approval routes, and the setup routes of an
// engine with no setup jobs (listenPages mounts the jobs).
func newPages(origin string, log *slog.Logger) *pageserver.Server {
	srv := pageserver.New(origin, log)
	srv.MountApprovals(approvalpage.NewApprovalHandlers(srv))
	srv.MountReverts(revertpage.NewRevertHandlers(srv))
	srv.MountPlugins(pluginpage.NewPluginHandlers(srv))
	srv.MountSetup(setuppage.NewConfiguredSetupHandlers(origin))
	return srv
}

// sessionDispatcher gives the pages to the Vault channel: it turns the
// channel's link, request and response into the pages' own types and back.
type sessionDispatcher struct{ pages *pageserver.Server }

func (d sessionDispatcher) Dispatch(ctx context.Context, link vault.SessionLink, req vault.Request) vault.Response {
	out := d.pages.Dispatch(ctx,
		pageserver.SessionLink{Token: link.Token, Item: link.Item},
		pageserver.SessionRequest{Method: req.Method, Path: req.Path, Headers: req.Headers, Body: req.Body})
	return vault.Response{Status: out.Status, ContentType: out.ContentType, Body: out.Body}
}

var _ setup.LocalBackend = setupbackend.Backend{}

// newLocalSetup builds the setup page's jobs on the engine's adapters.
func newLocalSetup(o setup.LocalOptions) (*setup.LocalService, error) {
	o.Backend, o.Providers = setupbackend.Backend{}, setupbackend.Providers()
	return setup.NewLocal(o)
}
