package mcpserver

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"connectrpc.com/connect"

	agentlinkv1 "github.com/basaltdbhq/basaltdb/api/agentlink/proto/basalt/agentlink/v1"
	"github.com/basaltdbhq/basaltdb/api/agentlink/proto/basalt/agentlink/v1/agentlinkv1connect"
	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
	"github.com/basaltdbhq/basaltdb/internal/lib/uniqueid"
)

// readHeaderTimeout bounds a request's headers on the agent socket.
const readHeaderTimeout = 10 * time.Second

// MaxMessageBytes is the longest message either side of the link reads, as
// the MCP client's stdio line is read.
const MaxMessageBytes = 16 << 20

// ServeSocket serves the agent's calls on ln until ctx ends. peer checks each
// connection's OS user ("" admits it, anything else is the refusal the shim
// shows), and gate admits each call. Once draining ends, the
// server stops taking connections and returns when every call it runs is
// answered (http.Server.Shutdown); a call that arrives meanwhile is answered
// Unavailable and not run. When ctx ends, every connection is closed.
func (s *Server) ServeSocket(ctx, draining context.Context, ln *net.UnixListener, peer func(*net.UnixConn) string, gate Gate) error {
	path, h := agentlinkv1connect.NewAgentLinkServiceHandler(&link{s: s, instance: uniqueid.New()},
		connect.WithInterceptors(linkInterceptor{s: s, gate: gate}), connect.WithReadMaxBytes(MaxMessageBytes))
	mux := http.NewServeMux()
	mux.Handle(path, h)
	// conns counts the open connections: a connection's goroutine runs its
	// call, so ServeSocket returns only once every call it ran returned.
	var conns sync.WaitGroup
	srv := &http.Server{
		Handler: mux,
		ConnState: func(_ net.Conn, st http.ConnState) {
			switch st { //nolint:exhaustive // only a connection's start and end count
			case http.StateNew:
				conns.Add(1)
			case http.StateClosed, http.StateHijacked:
				conns.Done()
			}
		},
		ReadHeaderTimeout: readHeaderTimeout,
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ConnContext: func(c context.Context, conn net.Conn) context.Context {
			uc, _ := conn.(*sniffedConn) // the only kind oldShimListener returns
			return context.WithValue(c, refusalKey{}, peer(uc.UnixConn))
		},
	}
	stop := context.AfterFunc(ctx, func() { _ = srv.Close() })
	defer stop()
	shut := make(chan struct{})
	go func() {
		defer close(shut)
		select {
		case <-draining.Done():
		case <-ctx.Done():
		}
		_ = srv.Shutdown(ctx)
	}()
	// Serve calls ConnState(StateNew) before it starts each connection, so
	// once it returned no connection is added while conns is waited for.
	err := srv.Serve(oldShimListener{UnixListener: ln, minShim: s.minShim, build: s.info.Version})
	if !errors.Is(err, http.ErrServerClosed) {
		_ = srv.Close()
		conns.Wait()
		return err
	}
	<-shut
	conns.Wait()
	return nil
}

// refusalKey carries the connection's PeerCheck answer.
type refusalKey struct{}

// linkInterceptor refuses a peer of another OS user and a shim that is too
// old, and admits each call through the restart gate.
type linkInterceptor struct {
	s    *Server
	gate Gate
}

func (i linkInterceptor) WrapUnary(next connect.UnaryFunc) connect.UnaryFunc {
	return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		if refusal, _ := ctx.Value(refusalKey{}).(string); refusal != "" {
			// The refused peer's connection ends with this answer.
			cerr := connect.NewError(connect.CodePermissionDenied, errors.New(refusal))
			cerr.Meta().Set("Connection", "close")
			return nil, cerr
		}
		shim, _ := strconv.Atoi(req.Header().Get(HeaderShimProtocol))
		if shim < i.s.minShim {
			engine := Hello{Protocol: ShimProtocol, Build: i.s.info.Version}
			return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New(ShimTooOldMessage(Hello{Protocol: shim}, engine, i.s.minShim)))
		}
		if req.Spec().Procedure == agentlinkv1connect.AgentLinkServiceHelloProcedure ||
			req.Spec().Procedure == agentlinkv1connect.AgentLinkServiceListToolsProcedure {
			return next(ctx, req)
		}
		if !i.gate.Begin() {
			return nil, connect.NewError(connect.CodeUnavailable, errors.New(RestartingMessage))
		}
		defer i.gate.End()
		return next(ctx, req)
	}
}

func (linkInterceptor) WrapStreamingClient(next connect.StreamingClientFunc) connect.StreamingClientFunc {
	return next
}

func (linkInterceptor) WrapStreamingHandler(next connect.StreamingHandlerFunc) connect.StreamingHandlerFunc {
	return next
}

// link is the AgentLinkService of one served socket.
type link struct {
	s        *Server
	instance string
}

func answer[T any](l *link, msg *T) *connect.Response[T] {
	resp := connect.NewResponse(msg)
	resp.Header().Set(HeaderEngineInstance, l.instance)
	return resp
}

func (l *link) Hello(_ context.Context, _ *connect.Request[agentlinkv1.HelloRequest]) (*connect.Response[agentlinkv1.HelloResponse], error) {
	return answer(l, &agentlinkv1.HelloResponse{
		Protocol: ShimProtocol, Build: l.s.info.Version, MinShimProtocol: int32(l.s.minShim),
		OperatedBy: l.s.info.OperatedBy, PagesOrigin: l.s.info.PagesOrigin,
	}), nil
}

func (l *link) ListTools(context.Context, *connect.Request[agentlinkv1.ListToolsRequest]) (*connect.Response[agentlinkv1.ListToolsResponse], error) {
	out := make([]*agentlinkv1.Tool, 0, len(l.s.tools))
	for _, t := range l.s.tools {
		schema := t.InputSchema
		if schema == nil {
			schema = map[string]any{"type": "object"}
		}
		raw, err := json.Marshal(schema)
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, err)
		}
		out = append(out, &agentlinkv1.Tool{Name: t.Name, Description: t.Description, InputSchemaJson: raw})
	}
	return answer(l, &agentlinkv1.ListToolsResponse{Tools: out}), nil
}

func (l *link) CallTool(ctx context.Context, req *connect.Request[agentlinkv1.CallToolRequest]) (*connect.Response[agentlinkv1.CallToolResponse], error) {
	tool, ok := l.s.Lookup(req.Msg.GetName())
	if !ok {
		return nil, connect.NewError(connect.CodeNotFound, errors.New("unknown tool: "+req.Msg.GetName()))
	}
	text, isError := Call(ctx, tool, req.Msg.GetArgumentsJson(), req.Msg.GetMetaJson(), l.s.info.OnPanic)
	out := &agentlinkv1.CallToolResponse{Text: text, IsError: isError}
	if !isError && l.s.info.Notice != nil {
		out.Notice = l.s.info.Notice()
	}
	return answer(l, out), nil
}

func (l *link) BeginPluginUpload(ctx context.Context, _ *connect.Request[agentlinkv1.BeginPluginUploadRequest]) (*connect.Response[agentlinkv1.BeginPluginUploadResponse], error) {
	if l.s.uploads == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("the engine takes no plugin uploads"))
	}
	id, part, err := l.s.uploads.Begin(ctx)
	if err != nil {
		return nil, uploadError(err)
	}
	return answer(l, &agentlinkv1.BeginPluginUploadResponse{UploadId: id, MaxPartBytes: int64(part)}), nil
}

func (l *link) UploadPluginPart(ctx context.Context, req *connect.Request[agentlinkv1.UploadPluginPartRequest]) (*connect.Response[agentlinkv1.UploadPluginPartResponse], error) {
	if l.s.uploads == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("the engine takes no plugin uploads"))
	}
	m := req.Msg
	path, size, err := l.s.uploads.Part(ctx, m.GetUploadId(), m.GetPath(), m.GetOffset(), m.GetData())
	if err != nil {
		return nil, uploadError(err)
	}
	return answer(l, &agentlinkv1.UploadPluginPartResponse{Path: path, Size: size}), nil
}

// uploadError is an upload's refusal: FailedPrecondition with the tool
// error body as its detail, which the shim answers the call with.
func uploadError(err error) error {
	var te *toolresult.ToolError
	if !errors.As(err, &te) {
		return connect.NewError(connect.CodeInternal, err)
	}
	cerr := connect.NewError(connect.CodeFailedPrecondition, errors.New(te.Message))
	raw, merr := json.Marshal(te)
	if merr != nil {
		return cerr
	}
	if d, derr := connect.NewErrorDetail(&agentlinkv1.ToolError{Json: raw}); derr == nil {
		cerr.AddDetail(d)
	}
	return cerr
}

// oldShimListener answers a shim of protocol 1 or older, which writes a
// JSON-RPC line where HTTP is expected, with the one refusal line it reads
// as the engine's refusal (the null-id -32001 line), so its client gets the
// reconnect step instead of the HTTP server's 400.
type oldShimListener struct {
	*net.UnixListener
	minShim int
	build   string
}

func (l oldShimListener) Accept() (net.Conn, error) {
	c, err := l.AcceptUnix()
	if err != nil {
		return nil, err
	}
	return &sniffedConn{UnixConn: c, in: bufio.NewReader(c), l: l}, nil
}

// sniffedConn is a connection whose first byte was looked at.
type sniffedConn struct {
	*net.UnixConn
	in     *bufio.Reader
	l      oldShimListener
	looked bool
}

// legacyLineStart is the first byte of a JSON-RPC line; an HTTP request
// starts with a method name.
const legacyLineStart = '{'

func (c *sniffedConn) Read(p []byte) (int, error) {
	if !c.looked {
		c.looked = true
		if b, err := c.in.Peek(1); err == nil && b[0] == legacyLineStart {
			c.refuseOldShim()
			return 0, net.ErrClosed
		}
	}
	return c.in.Read(p)
}

// refuseOldShim writes the refusal line an old shim turns into an answer
// to each of its client's requests.
func (c *sniffedConn) refuseOldShim() {
	engine := Hello{Protocol: ShimProtocol, Build: c.l.build}
	line, err := json.Marshal(legacyRefusal{JSONRPC: "2.0", Error: legacyError{Code: legacyPeerRefused, Message: ShimTooOldMessage(Hello{Protocol: 1}, engine, c.l.minShim)}})
	if err != nil {
		return
	}
	_, _ = c.Write(append(line, '\n'))
	_ = c.CloseWrite()
}

// legacyPeerRefused is the code of the refusal line shims of protocol 1
// read.
const legacyPeerRefused = -32001

type legacyRefusal struct {
	JSONRPC string      `json:"jsonrpc"`
	ID      *string     `json:"id"`
	Error   legacyError `json:"error"`
}

type legacyError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}
