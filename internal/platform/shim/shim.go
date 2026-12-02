// Package shim is the agent's MCP server process (`basalt mcp`). It speaks
// MCP to the client over stdio with the official go-sdk, and calls the
// engine over ConnectRPC on the agent's Unix socket: one CallTool per tool
// call, with the call's context, so a client's cancel cancels the engine
// call. It holds no secret and never parses SQL. When the socket does not
// answer, it answers from a fallback (CONTRACT.md, Next steps, Startup
// failures) and tries the socket again on the next call.
package shim

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"connectrpc.com/connect"
	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	agentlinkv1 "github.com/basaltdbhq/basaltdb/api/agentlink/proto/basalt/agentlink/v1"
	"github.com/basaltdbhq/basaltdb/api/agentlink/proto/basalt/agentlink/v1/agentlinkv1connect"
	"github.com/basaltdbhq/basaltdb/internal/lib/buildinfo"
	"github.com/basaltdbhq/basaltdb/internal/platform/mcpserver"
)

const (
	// DefaultReconnectWait is long enough for a service manager to restart
	// the engine.
	DefaultReconnectWait = 15 * time.Second
	// DefaultStartWait is how long a call waits for an engine that
	// Options.Start started, or found starting.
	DefaultStartWait = 15 * time.Second
	reconnectPoll    = 100 * time.Millisecond
	// helloWait bounds one hello: an engine that stays silent is down.
	helloWait = 3 * time.Second
	// maxSends bounds how often one call goes to the engine: once, plus one
	// resend after a restart or a read-only call the engine dropped.
	maxSends = 2
)

// JSON-RPC codes of the answers the shim gives on the engine's behalf.
const (
	codeServer          = -32000
	codeVersionMismatch = -32002
	codeRestarting      = -32003
)

// Fallback answers what the engine does not (statusmcp.EngineDown).
type Fallback struct {
	// Tools are the tools served while the engine does not answer.
	Tools []mcpserver.Tool
	// Instructions are the MCP server's instructions.
	Instructions string
	// Abandoned is the result text of a call the engine took but never
	// answered: always an error, never a replay.
	Abandoned func(tool string) string
}

// Options tune ServeWith.
type Options struct {
	// ReconnectWait is how long a call waits for an engine that was serving
	// this session and went away; zero means DefaultReconnectWait, negative
	// means do not wait.
	ReconnectWait time.Duration
	// MinEngineProtocol is the oldest engine protocol this shim works with
	// (default mcpserver.MinEngineProtocol).
	MinEngineProtocol int
	// Start, when set, is called when a call finds no engine and the engine
	// was not up a moment ago; it returns once it started one (or found one
	// starting) or failed. The shim then waits up to StartWait for the
	// socket before answering from the fallback.
	Start func(ctx context.Context) error
	// StartWait is how long to wait for the socket after Start; zero means
	// DefaultStartWait.
	StartWait time.Duration
	// Open, when set, opens a link in the person's browser (CONTRACT.md,
	// Auto-open). Nil opens nothing.
	Open func(ctx context.Context, link string) error
	// UploadPlugin, when set, reads and uploads the plugin folder a
	// request_plugin call names. Nil uploads nothing.
	UploadPlugin PluginUploader
	// UploadAllowed, given who the engine's hello says operates it and its
	// local page origin, says whether UploadPlugin runs for it.
	UploadAllowed func(operatedBy, pagesOrigin string) bool
}

// ServeWith serves MCP to the client on in and out until in ends or ctx is
// done, calling the engine at socketPath for every tool call.
func ServeWith(ctx context.Context, socketPath string, fallback Fallback, in io.Reader, out io.Writer, opts Options) error {
	if fallback.Abandoned == nil {
		panic("shim: fallback server required")
	}
	r := newRelay(socketPath, fallback, opts)
	r.srv = mcp.NewServer(&mcp.Implementation{Name: "basalt", Version: buildinfo.Version}, &mcp.ServerOptions{
		Instructions: fallback.Instructions,
		Capabilities: &mcp.ServerCapabilities{Tools: &mcp.ToolCapabilities{ListChanged: true}},
	})
	if _, err := r.link(ctx); err != nil {
		r.setTools(fallbackSpecs(fallback.Tools))
	}
	err := r.srv.Run(ctx, &mcp.IOTransport{Reader: io.NopCloser(in), Writer: nopCloser{out}})
	if errors.Is(err, context.Canceled) {
		return nil // the caller stopped basalt mcp
	}
	return err
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }

// newLinkClient is a ConnectRPC client of the engine at socketPath that
// says this shim's protocol on every request.
func newLinkClient(socketPath string) agentlinkv1connect.AgentLinkServiceClient {
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		c, err := d.DialContext(ctx, "unix", socketPath)
		if err != nil {
			return nil, err
		}
		return &lineSniffer{Conn: c}, nil
	}}
	say := connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			req.Header().Set(mcpserver.HeaderShimProtocol, strconv.Itoa(mcpserver.ShimProtocol))
			return next(ctx, req)
		}
	})
	return agentlinkv1connect.NewAgentLinkServiceClient(&http.Client{Transport: tr}, "http://basalt-engine",
		connect.WithInterceptors(say), connect.WithReadMaxBytes(mcpserver.MaxMessageBytes))
}

// relay is the shim's link to the engine.
type relay struct {
	client    agentlinkv1connect.AgentLinkServiceClient
	srv       *mcp.Server
	fallback  Fallback
	minEngine int

	reconnectWait time.Duration
	start         func(ctx context.Context) error
	startWait     time.Duration
	files         requestFiles
	opener        *autoOpener
	upload        PluginUploader
	uploadAllowed func(operatedBy, pagesOrigin string) bool

	// linkMu is held while the shim says hello, waits or starts the engine:
	// one call does it, the others wait for its answer.
	linkMu sync.Mutex
	mu     sync.Mutex
	// engine is the hello answer of the engine the shim is linked to, nil
	// when it must say hello again; instance is that engine's instance.
	engine   *agentlinkv1.HelloResponse
	instance string
	// wasUp is set while the engine answered the last hello; only then does
	// a call wait for it to come back, so a stopped engine costs one wait.
	wasUp bool
	// tools are the tools the MCP server lists, by name.
	tools   map[string]toolSpec
	noticed bool
}

func newRelay(socketPath string, fallback Fallback, opts Options) *relay {
	r := &relay{
		client: newLinkClient(socketPath), fallback: fallback, minEngine: mcpserver.MinEngineProtocol,
		reconnectWait: DefaultReconnectWait, start: opts.Start, startWait: DefaultStartWait,
		files: defaultRequestFiles(), opener: newAutoOpener(opts.Open), upload: opts.UploadPlugin, uploadAllowed: opts.UploadAllowed,
		tools: map[string]toolSpec{},
	}
	if opts.ReconnectWait != 0 {
		r.reconnectWait = opts.ReconnectWait
	}
	if opts.StartWait != 0 {
		r.startWait = opts.StartWait
	}
	if opts.MinEngineProtocol != 0 {
		r.minEngine = opts.MinEngineProtocol
	}
	return r
}

// linkError is an answer the engine gave instead of serving the shim: the
// call is answered with it as a JSON-RPC error.
type linkError struct {
	code    int64
	message string
}

func (e *linkError) Error() string { return e.message }

func (e *linkError) wire() error { return &jsonrpc.Error{Code: e.code, Message: e.message} }

// link is the engine's hello answer, saying hello first when the shim is
// not linked: it waits for an engine that was up, or starts one, as
// dialWaiting does. An error is a *linkError, or the engine is unreachable.
func (r *relay) link(ctx context.Context) (*agentlinkv1.HelloResponse, error) {
	r.linkMu.Lock()
	defer r.linkMu.Unlock()
	if eng := r.linked(); eng != nil {
		return eng, nil
	}
	eng, err := r.hello(ctx)
	if unreachable(err) {
		eng, err = r.dialWaiting(ctx, err)
	}
	if err != nil {
		return nil, err
	}
	if err := r.syncTools(ctx); err != nil {
		// Not linked: the next call lists the tools again.
		r.unlink()
		return nil, refusal(err)
	}
	return eng, nil
}

func (r *relay) linked() *agentlinkv1.HelloResponse {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.engine
}

// unlink makes the next call say hello again.
func (r *relay) unlink() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.engine = nil
}

// hello asks the engine for its version. A refusal or an engine too old
// is a *linkError.
func (r *relay) hello(ctx context.Context) (*agentlinkv1.HelloResponse, error) {
	hctx, cancel := context.WithTimeout(ctx, helloWait)
	defer cancel()
	resp, err := r.client.Hello(hctx, connect.NewRequest(&agentlinkv1.HelloRequest{Protocol: mcpserver.ShimProtocol, Build: buildinfo.Version}))
	switch {
	case errors.Is(err, errLineEngine):
		return nil, r.engineTooOld(1, "")
	case err != nil:
		return nil, refusal(err)
	}
	eng := resp.Msg
	if int(eng.GetProtocol()) < r.minEngine {
		return nil, r.engineTooOld(int(eng.GetProtocol()), eng.GetBuild())
	}
	r.mu.Lock()
	r.engine, r.instance, r.wasUp = eng, resp.Header().Get(mcpserver.HeaderEngineInstance), true
	r.mu.Unlock()
	return eng, nil
}

// errLineEngine is an engine's answer that starts with '{' where an HTTP
// status line belongs: an engine of protocol 1 or older answers every line
// it reads with a JSON-RPC line.
var errLineEngine = errors.New("the engine answered with a JSON-RPC line, not HTTP")

// lineSniffer fails the first read of a connection with errLineEngine when
// the engine's answer starts with '{', and every write after it, so the
// error the HTTP client reports is that one whichever side fails first.
type lineSniffer struct {
	net.Conn
	looked bool // the HTTP client reads a connection from one goroutine
	lines  atomic.Bool
}

func (c *lineSniffer) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if !c.looked && n > 0 {
		c.looked = true
		if p[0] == '{' {
			c.lines.Store(true)
			return 0, errLineEngine
		}
	}
	return n, err
}

func (c *lineSniffer) Write(p []byte) (int, error) {
	if c.lines.Load() {
		return 0, errLineEngine
	}
	return c.Conn.Write(p)
}

func (r *relay) engineTooOld(protocol int, build string) *linkError {
	me := mcpserver.Hello{Protocol: mcpserver.ShimProtocol, Build: buildinfo.Version}
	them := mcpserver.Hello{Protocol: protocol, Build: build}
	return &linkError{code: codeServer, message: mcpserver.EngineTooOldMessage(me, them, r.minEngine)}
}

// refusal is err as a *linkError when the engine refused the shim, and err
// unchanged otherwise.
func refusal(err error) error {
	if !connect.IsWireError(err) {
		return err
	}
	if connect.CodeOf(err) == connect.CodeFailedPrecondition {
		return &linkError{code: codeVersionMismatch, message: connectMessage(err)}
	}
	return &linkError{code: codeServer, message: connectMessage(err)}
}

func connectMessage(err error) string {
	var ce *connect.Error
	if errors.As(err, &ce) {
		return ce.Message()
	}
	return err.Error()
}

// unreachable reports whether err says no engine answered at all.
func unreachable(err error) bool {
	var le *linkError
	return err != nil && !errors.As(err, &le) && !errors.Is(err, context.Canceled)
}

// dialWaiting says hello again, and when the engine was up until now keeps
// trying for reconnectWait: the engine is restarting, not gone. When it
// never comes back, or was not up, and there is a starter, it starts one.
func (r *relay) dialWaiting(ctx context.Context, err error) (*agentlinkv1.HelloResponse, error) {
	r.mu.Lock()
	wasUp := r.wasUp
	r.mu.Unlock()
	if wasUp && r.reconnectWait > 0 {
		if eng, werr := r.waitFor(ctx, r.reconnectWait, err); eng != nil || !unreachable(werr) || ctx.Err() != nil {
			return eng, werr
		}
	}
	r.mu.Lock()
	r.wasUp = false
	r.mu.Unlock()
	if r.start == nil {
		return nil, err
	}
	began := time.Now()
	serr := r.start(ctx)
	// The engine may already answer, and a short wait would end before the
	// first poll.
	eng, herr := r.hello(ctx)
	if !unreachable(herr) || serr != nil {
		return eng, herr
	}
	// The starter's own wait counts: a call never waits longer than
	// startWait in all.
	return r.waitFor(ctx, max(r.startWait-time.Since(began), 0), herr)
}

// waitFor says hello every reconnectPoll until wait passes.
func (r *relay) waitFor(ctx context.Context, wait time.Duration, err error) (*agentlinkv1.HelloResponse, error) {
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	tick := time.NewTicker(reconnectPoll)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil, err
		case <-deadline.C:
			return nil, err
		case <-tick.C:
			eng, herr := r.hello(ctx)
			if !unreachable(herr) {
				return eng, herr
			}
			err = herr
		}
	}
}

// handle is the MCP handler of every tool: it calls the engine, and answers
// from the fallback while the engine does not answer.
func (r *relay) handle(ctx context.Context, req *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
	name, args := req.Params.Name, req.Params.Arguments
	for sends := 0; ; sends++ {
		eng, err := r.link(ctx)
		if err != nil {
			return r.unlinked(ctx, name, args, err)
		}
		msg, answered := r.prepare(ctx, eng, name, args, req.Params.Meta)
		if answered != nil {
			return answered, nil
		}
		resp, err := r.client.CallTool(ctx, connect.NewRequest(msg))
		if err == nil {
			r.seen(ctx, resp.Header().Get(mcpserver.HeaderEngineInstance))
			return r.result(ctx, eng, resp.Msg), nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		r.unlink()
		resend, out, oerr := r.failed(name, err, sends+1 < maxSends)
		if !resend {
			return out, oerr
		}
	}
}

// failed is how a call the engine did not answer is answered: resend is true
// when it goes to the engine once more (nothing ran, or it reads only).
func (r *relay) failed(name string, err error, mayResend bool) (resend bool, out *mcp.CallToolResult, werr error) {
	if !connect.IsWireError(err) {
		if mayResend && (neverSent(err) || readOnlyTools[name]) {
			return true, nil, nil
		}
		return false, &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: r.fallback.Abandoned(name)}}, IsError: true}, nil
	}
	if connect.CodeOf(err) == connect.CodeUnavailable {
		// The engine is restarting and did not run it.
		if mayResend {
			return true, nil, nil
		}
		return false, nil, &jsonrpc.Error{Code: codeRestarting, Message: mcpserver.RestartingMessage}
	}
	if connect.CodeOf(err) == connect.CodeNotFound {
		return false, nil, &jsonrpc.Error{Code: jsonrpc.CodeInvalidParams, Message: connectMessage(err)}
	}
	var le *linkError
	errors.As(refusal(err), &le)
	return false, nil, le.wire()
}

// neverSent reports whether err failed before the request left: the
// connection could not be opened.
func neverSent(err error) bool {
	var op *net.OpError
	return errors.As(err, &op) && op.Op == "dial"
}

// unlinked answers a call no engine took: the engine's refusal, or the
// fallback's tool.
func (r *relay) unlinked(ctx context.Context, name string, args json.RawMessage, err error) (*mcp.CallToolResult, error) {
	var le *linkError
	if errors.As(err, &le) {
		return nil, le.wire()
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	for _, t := range r.fallback.Tools {
		if t.Name == name {
			text, isError := mcpserver.Call(ctx, t, args, nil, nil)
			return textResult(text, isError), nil
		}
	}
	return nil, &jsonrpc.Error{Code: codeServer, Message: "the basalt engine does not answer on this agent's socket"}
}

// seen relinks in the background when an answer came from another engine
// instance than the hello: the engine restarted, and its tools may differ.
func (r *relay) seen(ctx context.Context, instance string) {
	r.mu.Lock()
	changed := instance != "" && instance != r.instance
	r.mu.Unlock()
	if !changed {
		return
	}
	r.unlink()
	go func() { _, _ = r.link(context.WithoutCancel(ctx)) }()
}

// result is the engine's answer as the client gets it: request files
// written, the notice added to the first successful one, and the links of
// a person-operated engine's local pages opened.
func (r *relay) result(ctx context.Context, eng *agentlinkv1.HelloResponse, msg *agentlinkv1.CallToolResponse) *mcp.CallToolResult {
	text := r.files.attachResult(msg.GetText())
	res := textResult(text, msg.GetIsError())
	if msg.GetNotice() != "" && r.firstNotice() {
		res.Content = append(res.Content, &mcp.TextContent{Text: msg.GetNotice()})
	}
	r.opener.answer(ctx, eng.GetOperatedBy(), eng.GetPagesOrigin(), text)
	return res
}

func (r *relay) firstNotice() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	first := !r.noticed
	r.noticed = true
	return first
}

func textResult(text string, isError bool) *mcp.CallToolResult {
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: text}}, IsError: isError}
}

// toolSpec is a tool as the MCP server lists it.
type toolSpec struct {
	description string
	schema      string
}

func fallbackSpecs(tools []mcpserver.Tool) map[string]toolSpec {
	out := make(map[string]toolSpec, len(tools))
	for _, t := range tools {
		raw, err := t.SchemaJSON()
		if err != nil {
			continue
		}
		out[t.Name] = toolSpec{description: t.Description, schema: string(raw)}
	}
	return out
}

// syncTools lists the engine's tools and serves them; a list it cannot read
// keeps the tools served now. The call that links may be cancelled: the list
// is read to the end anyway.
func (r *relay) syncTools(ctx context.Context) error {
	lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), helloWait)
	defer cancel()
	resp, err := r.client.ListTools(lctx, connect.NewRequest(&agentlinkv1.ListToolsRequest{}))
	if err != nil {
		return err
	}
	want := make(map[string]toolSpec, len(resp.Msg.GetTools()))
	for _, t := range resp.Msg.GetTools() {
		want[t.GetName()] = toolSpec{description: t.GetDescription(), schema: string(t.GetInputSchemaJson())}
	}
	r.setTools(want)
	return nil
}

// setTools serves want. Only tools that changed are added or removed, so
// the client gets tools/list_changed (from the SDK) only when the list
// differs.
func (r *relay) setTools(want map[string]toolSpec) {
	r.mu.Lock()
	var gone []string
	for name := range r.tools {
		if _, ok := want[name]; !ok {
			gone = append(gone, name)
		}
	}
	var add []string
	for name, spec := range want {
		if have, ok := r.tools[name]; !ok || have != spec {
			add = append(add, name)
		}
	}
	r.tools = want
	r.mu.Unlock()
	if len(gone) > 0 {
		r.srv.RemoveTools(gone...)
	}
	for _, name := range add {
		spec := want[name]
		r.srv.AddTool(&mcp.Tool{Name: name, Description: spec.description, InputSchema: json.RawMessage(spec.schema)}, r.handle)
	}
}
