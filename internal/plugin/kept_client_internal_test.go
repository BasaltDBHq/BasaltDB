package plugin

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"path/filepath"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/guidance"
	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
)

// keptClient calls the engine-kept plugin methods in process, as the OS
// user uid with scope (nil: a person, who may name every agent).
type keptClient struct {
	s     *KeptPlugins
	uid   func() uint32
	scope Scope
}

func (c keptClient) PluginUploadBegin(ctx context.Context) (PluginUploadBeginResult, error) {
	return c.s.UploadBegin(ctx, c.uid())
}

func (c keptClient) PluginUploadPart(ctx context.Context, p PluginUploadPartParams) (PluginUploadPartResult, error) {
	return c.s.UploadPart(ctx, c.uid(), p)
}

func (c keptClient) PluginOpen(ctx context.Context, p PluginOpenParams) (PluginOpenResult, error) {
	return c.s.Open(ctx, c.uid(), c.scope, p)
}

func (c keptClient) PluginList(ctx context.Context) (PluginListResult, error) {
	return c.s.List(ctx, c.scope)
}

func (c keptClient) PluginDisable(ctx context.Context, p PluginEntryParams) (PluginEntryResult, error) {
	return c.s.Disable(ctx, c.scope, p)
}

func (c keptClient) PluginRemove(ctx context.Context, p PluginEntryParams) (PluginEntryResult, error) {
	return c.s.Remove(ctx, c.scope, p)
}

// PluginUpload begins an upload and sends files in parts of at most the
// engine's maxPartBytes, as basalt mcp does.
func (c keptClient) PluginUpload(ctx context.Context, files []UploadFile) (uuid.UUID, error) {
	begun, err := c.PluginUploadBegin(ctx)
	if err != nil {
		return uuid.Nil, err
	}
	part := begun.MaxPartBytes
	if part <= 0 {
		return uuid.Nil, errors.New("no part size")
	}
	for _, f := range files {
		if len(f.Data) == 0 {
			if _, err := c.PluginUploadPart(ctx, PluginUploadPartParams{UploadID: begun.UploadID, Path: f.Path}); err != nil {
				return uuid.Nil, err
			}
			continue
		}
		for off := 0; off < len(f.Data); off += part {
			chunk := f.Data[off:min(off+part, len(f.Data))]
			if _, err := c.PluginUploadPart(ctx, PluginUploadPartParams{
				UploadID: begun.UploadID, Path: f.Path, Offset: int64(off), Data: base64.RawURLEncoding.EncodeToString(chunk),
			}); err != nil {
				return uuid.Nil, err
			}
		}
	}
	return begun.UploadID, nil
}

// serveAgentSocket serves caller's upload calls of p on a Unix socket
// under dir, as the engine serves them on the agent's own socket, and
// returns its path.
func serveAgentSocket(t *testing.T, dir string, p *Requests, caller string, served func() error) string {
	t.Helper()
	srv := mcpserver.NewServer(mcpserver.Info{Version: "test"})
	if p != nil {
		srv = srv.WithUploads(testUploads{p: p, caller: caller, served: served})
	}
	sock := filepath.Join(dir, caller+".sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() {
		_ = srv.ServeSocket(ctx, ctx, ln, func(*net.UnixConn) string { return "" }, openGate{})
	}()
	return sock
}

type openGate struct{}

func (openGate) Begin() bool { return true }
func (openGate) End()        {}

// testUploads is the plumbing of the engine's upload calls on an agent's
// socket, for the tests that send files through the shim. It maps only the
// refusals they look at.
type testUploads struct {
	p      *Requests
	caller string
	served func() error
}

func uploadFail(err error) *toolresult.ToolError {
	var te *toolresult.ToolError
	var r *PluginRefusedError
	switch {
	case errors.As(err, &te):
		return te
	case errors.As(err, &r):
		return &toolresult.ToolError{Code: "PLUGIN_REFUSED", Reason: r.Reason, Message: r.Message}
	}
	return &toolresult.ToolError{Code: guidance.CodeInternal, Message: err.Error()}
}

func (u testUploads) Begin(ctx context.Context) (string, int, error) {
	out, err := u.p.UploadBegin(ctx, u.caller, u.served)
	if err != nil {
		return "", 0, uploadFail(err)
	}
	return out.UploadID.String(), out.MaxPartBytes, nil
}

func (u testUploads) Part(ctx context.Context, id, path string, off int64, data []byte) (string, int64, error) {
	raw, err := json.Marshal(map[string]any{"uploadId": id, "path": path, "offset": off, "data": base64.RawURLEncoding.EncodeToString(data)})
	if err != nil {
		return "", 0, err
	}
	out, err := u.p.UploadPart(ctx, u.caller, u.served, raw)
	if err != nil {
		return "", 0, uploadFail(err)
	}
	return out.Path, out.Size, nil
}
