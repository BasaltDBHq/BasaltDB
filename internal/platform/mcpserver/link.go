package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"math"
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
		connect.WithInterceptors(linkInterceptor(s, gate)), connect.WithReadMaxBytes(MaxMessageBytes))
	mux := http.NewServeMux()
	mux.Handle(path, h)
	errw := connect.NewErrorWriter()
	// conns counts the open connections: a connection's goroutine runs its
	// call, so ServeSocket returns only once every call it ran returned.
	var conns sync.WaitGroup
	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if refusal, _ := r.Context().Value(refusalKey{}).(string); refusal != "" {
				// Refused before its body is read, so a stalled peer of another
				// OS user cannot hold the connection; it ends with this answer.
				w.Header().Set("Connection", "close")
				_ = errw.Write(w, r, connect.NewError(connect.CodePermissionDenied, errors.New(refusal)))
				return
			}
			mux.ServeHTTP(w, r)
		}),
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
			uc, _ := conn.(*net.UnixConn) // the only kind a UnixListener returns
			return context.WithValue(c, refusalKey{}, peer(uc))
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
	err := srv.Serve(ln)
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

// linkInterceptor refuses a shim that is too old, and admits each call
// through the restart gate.
func linkInterceptor(s *Server, gate Gate) connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			shim, _ := strconv.Atoi(req.Header().Get(HeaderShimProtocol))
			if shim < s.minShim {
				engine := Hello{Protocol: ShimProtocol, Build: s.info.Version}
				return nil, connect.NewError(connect.CodeFailedPrecondition, errors.New(ShimTooOldMessage(Hello{Protocol: shim}, engine, s.minShim)))
			}
			if req.Spec().Procedure == agentlinkv1connect.AgentLinkServiceHelloProcedure ||
				req.Spec().Procedure == agentlinkv1connect.AgentLinkServiceListToolsProcedure {
				return next(ctx, req)
			}
			if !gate.Begin() {
				return nil, connect.NewError(connect.CodeUnavailable, errors.New(RestartingMessage))
			}
			defer gate.End()
			return next(ctx, req)
		}
	}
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
		raw, err := t.SchemaJSON()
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

func (l *link) CheckAccess(ctx context.Context, req *connect.Request[agentlinkv1.CheckAccessRequest]) (*connect.Response[agentlinkv1.CheckAccessResponse], error) {
	if l.s.access == nil {
		return nil, connect.NewError(connect.CodeUnimplemented, errors.New("the engine has no database for this agent yet"))
	}
	a, err := l.s.access.CheckAccess(ctx, req.Msg.GetSetupId())
	if err != nil {
		return nil, uploadError(err)
	}
	return answer(l, &agentlinkv1.CheckAccessResponse{
		Login: a.Login, GuardVersion: int32(min(a.GuardVersion, math.MaxInt32)), SetupRecorded: a.SetupRecorded,
	}), nil
}

// uploadError is an upload's or an access check's refusal:
// FailedPrecondition with the tool error body as its detail, which the shim
// answers the call with.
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
