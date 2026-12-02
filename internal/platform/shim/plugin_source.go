package shim

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"connectrpc.com/connect"

	agentlinkv1 "github.com/basaltdbhq/basaltdb/api/agentlink/proto/basalt/agentlink/v1"

	"github.com/basaltdbhq/basaltdb/internal/core/pluginmodel"
	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
	"github.com/basaltdbhq/basaltdb/internal/plugin"
)

// maxSourceBytes bounds what is read of a plugin folder: the upload's own
// cap (CONTRACT.md, Plugin approval in service mode, The upload).
const maxSourceBytes = 256 << 20

// ErrNoUploads: the engine takes no plugin uploads (it keeps no plugins of
// its own, or it is older), so the call goes to it without one and the
// engine says why it cannot take a plugin.
var ErrNoUploads = errors.New("the engine takes no plugin uploads")

// uploadWait bounds one upload: the engine answers each part at once.
const uploadWait = 2 * time.Minute

// Uploader is the plugin service's upload channel (plugin.PluginUploadChannel):
// it reads plugin folders, and uploads them to the engine over a second
// connection to the agent's own socket, as this process's OS user (the
// agent's), which the socket admits and the upload belongs to.
type Uploader struct{ socketPath string }

// NewUploader is the upload channel to the engine at the agent's socket
// socketPath.
func NewUploader(socketPath string) Uploader { return Uploader{socketPath: socketPath} }

// NewPluginUploader is basalt mcp's uploader of request_plugin folders: the
// plugin service's UploadFolder over the channel to the agent's socket at
// socketPath, answered as the engine takes it.
func NewPluginUploader(socketPath string) PluginUploader {
	ch := NewUploader(socketPath)
	return func(ctx context.Context, source string) (mcpserver.PluginUpload, error) {
		up, err := plugin.UploadFolder(ctx, ch, source)
		if err != nil {
			return mcpserver.PluginUpload{}, err
		}
		return mcpserver.PluginUpload{UploadID: up.UploadID, Name: up.Name, Executables: up.Executables}, nil
	}
}

// ReadSource reads the plugin folder dir for an upload (ReadPluginSource).
func (u Uploader) ReadSource(dir string) (plugin.UploadSource, error) {
	src, err := ReadPluginSource(dir)
	if err != nil {
		return plugin.UploadSource{}, err
	}
	return plugin.UploadSource{Files: src.Files, Executables: src.Executables, Name: src.Manifest.Name}, nil
}

// Upload sends files to the engine as one upload, within uploadWait, and
// returns its id.
func (u Uploader) Upload(ctx context.Context, files []plugin.UploadFile) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, uploadWait)
	defer cancel()
	return upload(ctx, u.socketPath, files)
}

// upload begins an upload and sends files in parts of at most the engine's
// maxPartBytes, in order, and returns the upload's id.
func upload(ctx context.Context, socketPath string, files []plugin.UploadFile) (string, error) {
	c := newLinkClient(socketPath)
	begun, err := c.BeginPluginUpload(ctx, connect.NewRequest(&agentlinkv1.BeginPluginUploadRequest{}))
	if err != nil {
		return "", uploadAnswer(err)
	}
	id, part := begun.Msg.GetUploadId(), int(begun.Msg.GetMaxPartBytes())
	if part <= 0 {
		return "", uploadFailed(fmt.Errorf("the engine offers parts of %d bytes", part))
	}
	send := func(path string, off int, chunk []byte) error {
		_, err := c.UploadPluginPart(ctx, connect.NewRequest(&agentlinkv1.UploadPluginPartRequest{UploadId: id, Path: path, Offset: int64(off), Data: chunk}))
		if err != nil {
			return uploadAnswer(err)
		}
		return nil
	}
	for _, f := range files {
		if len(f.Data) == 0 {
			// An empty file is one empty part at offset 0.
			if err := send(f.Path, 0, nil); err != nil {
				return "", err
			}
			continue
		}
		for off := 0; off < len(f.Data); off += part {
			if err := send(f.Path, off, f.Data[off:min(off+part, len(f.Data))]); err != nil {
				return "", err
			}
		}
	}
	return id, nil
}

// uploadAnswer is an upload call's error as the agent gets it: the engine's
// tool error, or ErrNoUploads when no engine takes uploads.
func uploadAnswer(err error) error {
	if !connect.IsWireError(err) {
		if neverSent(err) {
			return ErrNoUploads
		}
		return uploadFailed(err)
	}
	if connect.CodeOf(err) == connect.CodeUnimplemented {
		return ErrNoUploads
	}
	te := detailToolError(err)
	switch {
	case te == nil:
		return uploadFailed(errors.New(connectMessage(err)))
	case te.Code == codePluginRefused && len(te.NextSteps) > 0:
		// The tool's own refusal (where request_plugin is not served, or
		// cannot hand over a link), with the catalog's steps for its
		// reason: the agent gets it as the call's answer.
		return te
	case te.Code == codePluginRefused:
		return pluginRefusal(te.Reason, te.Message)
	case te.Code == "INVALID_ARGUMENT":
		return badFolder("%s", te.Message)
	}
	return uploadFailed(errors.New(te.Message))
}

// detailToolError is the tool error an upload refusal carries; nil when it
// carries none.
func detailToolError(err error) *toolresult.ToolError {
	var ce *connect.Error
	if !errors.As(err, &ce) {
		return nil
	}
	for _, d := range ce.Details() {
		v, derr := d.Value()
		if derr != nil {
			continue
		}
		msg, ok := v.(*agentlinkv1.ToolError)
		if !ok {
			continue
		}
		var te toolresult.ToolError
		if json.Unmarshal(msg.GetJson(), &te) == nil {
			return &te
		}
	}
	return nil
}

// codePluginRefused is the engine's refusal of a plugin change.
const codePluginRefused = "PLUGIN_REFUSED"

// uploadFailed is the answer to an upload that broke off.
func uploadFailed(err error) *toolresult.ToolError {
	return &toolresult.ToolError{
		Code: "INTERNAL", Message: "the plugin's files could not be handed to the engine: " + err.Error(),
		PersonMessage: "BasaltDB could not hand the plugin's files to its engine, so nothing was changed.",
		NextSteps:     []toolresult.NextStep{{Actor: toolresult.ActorAgent, Action: toolresult.ActionStop, Text: "Stop: the upload failed; do not retry in a loop."}},
	}
}

// refusal is PLUGIN_REFUSED as the engine words it, with the catalog's
// steps for these reasons: stop, and ask the person.
func pluginRefusal(reason, message string) *toolresult.ToolError {
	return &toolresult.ToolError{
		Code: codePluginRefused, Reason: reason, Message: message,
		PersonMessage: "BasaltDB did not add or change the plugin: " + message,
		NextSteps: []toolresult.NextStep{
			{Actor: toolresult.ActorAgent, Action: toolresult.ActionStop, Text: "Stop: the engine refused this plugin change; do not work around it."},
			{Actor: toolresult.ActorAgent, Action: toolresult.ActionAskPerson, Text: "Show the person the personMessage; only they can decide about this plugin."},
		},
	}
}

// badFolder is INVALID_ARGUMENT for a folder that cannot be read as a
// plugin.
func badFolder(format string, args ...any) *toolresult.ToolError {
	return &toolresult.ToolError{
		Code: "INVALID_ARGUMENT", Message: fmt.Sprintf(format, args...),
		NextSteps: []toolresult.NextStep{{Actor: toolresult.ActorAgent, Action: toolresult.ActionReviseCall, Tool: toolRequestPlugin, Text: "Call again with source naming the plugin's folder."}},
	}
}

// PluginSource is a plugin folder as read for an upload.
type PluginSource struct {
	Files []plugin.UploadFile
	// Executables are the listed files with an execute bit.
	Executables []string
	Manifest    pluginmodel.Manifest
}

// ReadPluginSource reads a plugin folder for an upload: the manifest, its
// .sig when there is one, and every file the manifest lists, each a regular
// file reached through no symlink, of at most maxSourceBytes in all.
// Executables are the listed files with an execute bit. A manifest that
// does not parse is PLUGIN_REFUSED BAD_MANIFEST; any other problem
// INVALID_ARGUMENT.
func ReadPluginSource(dir string) (PluginSource, error) {
	if !filepath.IsAbs(dir) {
		return PluginSource{}, badFolder("source must be an absolute path, not %q", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return PluginSource{}, badFolder("%s cannot be opened as a folder", dir)
	}
	defer func() { _ = root.Close() }()
	var total int64
	read := func(rel string, limit int64) ([]byte, bool, error) {
		parts := strings.Split(rel, "/")
		for i := 1; i <= len(parts); i++ {
			fi, err := root.Lstat(filepath.FromSlash(path.Join(parts[:i]...)))
			if err != nil {
				return nil, false, badFolder("%s cannot be read", filepath.Join(dir, rel))
			}
			if fi.Mode()&fs.ModeSymlink != 0 {
				return nil, false, badFolder("%s is a symlink, which a plugin may not hold", filepath.Join(dir, rel))
			}
		}
		f, err := root.OpenFile(filepath.FromSlash(rel), os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			return nil, false, badFolder("%s cannot be opened", filepath.Join(dir, rel))
		}
		defer func() { _ = f.Close() }()
		fi, err := f.Stat()
		if err != nil || !fi.Mode().IsRegular() {
			return nil, false, badFolder("%s is not a regular file", filepath.Join(dir, rel))
		}
		b, err := io.ReadAll(io.LimitReader(f, limit+1))
		if err != nil || int64(len(b)) > limit {
			return nil, false, badFolder("%s is too large", filepath.Join(dir, rel))
		}
		total += int64(len(b))
		if total > maxSourceBytes {
			return nil, false, badFolder("the plugin in %s is over %d bytes", dir, maxSourceBytes)
		}
		return b, fi.Mode().Perm()&0o111 != 0, nil
	}
	manifest, _, err := read(plugin.ManifestFile, plugin.MaxManifestBytes)
	if err != nil {
		return PluginSource{}, err
	}
	m, err := plugin.ParseManifest(manifest)
	if err != nil {
		return PluginSource{}, &toolresult.ToolError{
			Code: codePluginRefused, Reason: "BAD_MANIFEST", Message: "the plugin is refused: " + err.Error() + ". Nothing was written",
			PersonMessage: "The plugin was refused because its manifest breaks a rule (" + err.Error() + "). Its publisher must fix the manifest.",
			NextSteps:     []toolresult.NextStep{{Actor: toolresult.ActorAgent, Action: toolresult.ActionStop, Text: "Stop: the plugin's publisher must fix its manifest."}},
		}
	}
	files := []plugin.UploadFile{{Path: plugin.ManifestFile, Data: manifest}}
	if _, err := root.Lstat(plugin.SignatureFile); err == nil {
		sig, _, err := read(plugin.SignatureFile, plugin.MaxSignatureFileBytes)
		if err != nil {
			return PluginSource{}, err
		}
		files = append(files, plugin.UploadFile{Path: plugin.SignatureFile, Data: sig})
	}
	var execs []string
	for _, rel := range slices.Sorted(maps.Keys(m.Files)) {
		b, exec, err := read(rel, maxSourceBytes)
		if err != nil {
			return PluginSource{}, err
		}
		files = append(files, plugin.UploadFile{Path: rel, Data: b})
		if exec {
			execs = append(execs, rel)
		}
	}
	return PluginSource{Files: files, Executables: execs, Manifest: m}, nil
}
