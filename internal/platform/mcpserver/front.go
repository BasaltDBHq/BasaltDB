package mcpserver

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/basaltdbhq/basaltdb/internal/core/toolresult"
)

// JSON-RPC 2.0 error codes the front answers itself.
const (
	rpcErrParse          = -32700
	rpcErrInvalidRequest = -32600
	rpcErrMethodNotFound = -32601
)

// reconnectProtocolVersion is the version a pre-filled session speaks: the
// newest one negotiated by initialize.
const reconnectProtocolVersion = "2025-11-25"

// maxHeld bounds the notifications held before a connection's session is
// made; later ones are dropped.
const maxHeld = 64

// errSessionEnded is returned for a line the connection's SDK session
// ended before it could read.
var errSessionEnded = errors.New("mcp: the session ended")

// front reads the lines of one connection. It answers the hello and the
// methods beside MCP itself, and the lines the SDK cannot read, and hands
// every other line to the connection's go-sdk session. The session is made
// on the first request other than ping: until then the front answers ping
// itself and holds notifications, so a client that pings first still gets
// a session of its own from its initialize.
type front struct {
	s    *Server
	gate Gate
	sess *session
	// negotiates is true when the connection starts with the shim's hello
	// (Serve), false for a LineSession.
	negotiates bool
	shim       Hello
	// preFill says whether the session made for line, the connection's
	// first MCP request, starts as if initialize had been answered.
	preFill func(line []byte) bool

	out     *lockedWriter
	pending *pendingIDs
	// piped are the ids of the requests the last line handed to the
	// session, nil when it handed none (a LineSession waits for them).
	piped []jsonrpc.ID
	// wrote, when set (a LineSession), is told of the answers out took,
	// once they are written.
	wrote func([]*jsonrpc.Response)
	// held are the notifications read before the session was made.
	held [][]byte

	mu sync.Mutex
	// version is the protocol version the session negotiated, "" before an
	// initialize was answered (and on a 2026-07-28 session, which has
	// none).
	version string
	// initID and initDone are the initialize in flight while version is
	// "": initDone is closed once the SDK answers it.
	initID   jsonrpc.ID
	initDone chan struct{}

	ss    *mcp.ServerSession
	pw    *io.PipeWriter
	ended chan struct{} // closed when ss ends
}

func (s *Server) newFront(out io.Writer, gate Gate) *front {
	return &front{s: s, gate: gate, sess: &session{}, negotiates: true, preFill: needsPreFill, out: &lockedWriter{w: out}, pending: newPendingIDs()}
}

// line handles one inbound line.
func (f *front) line(ctx context.Context, line []byte) error {
	f.piped = nil
	if !json.Valid(line) {
		return writeResponse(f.out, nil, nil, &RPCError{Code: rpcErrParse, Message: "parse error"})
	}
	if f.negotiates {
		if handled, err := f.s.negotiate(f.out, line, &f.shim); handled {
			return err
		}
	}
	if req, ok := RequestOf(line); ok {
		if m, ok := f.s.methods[req.Method]; ok {
			return f.method(ctx, req, m)
		}
	}
	msgs, err := f.readable(line)
	if err != nil {
		return f.refuse(line, err)
	}
	if f.ss == nil {
		if done, err := f.beforeSession(line, msgs); done {
			return err
		}
	}
	ids := callIDs(msgs)
	if err := f.pending.add(ids); err != nil {
		return f.refuse(line, err)
	}
	if f.ss == nil {
		if err := f.connect(ctx, line); err != nil {
			return err
		}
	}
	initDone := f.awaitInitialize(msgs)
	for _, m := range msgs {
		if id, ok := cancelledID(m); ok {
			f.pending.cancel(id) // the client gave up on it
		}
	}
	if err := f.pipe(line); err != nil {
		return err
	}
	f.piped = ids
	if initDone != nil {
		// The next line is read once the session is initialized, so it
		// meets the version the initialize settled on.
		select {
		case <-initDone:
		case <-f.ended:
		case <-ctx.Done():
		}
	}
	return nil
}

// method answers a request for one of the methods beside MCP's own.
func (f *front) method(ctx context.Context, req Request, m MethodFunc) error {
	if !f.gate.Begin() {
		return WriteError(f.out, req.ID, ErrCodeRestarting, RestartingMessage)
	}
	defer f.gate.End()
	out, err := m(ctx, req.Params)
	if err == nil {
		return writeResponse(f.out, req.ID, out, nil)
	}
	var te *toolresult.ToolError
	if errors.As(err, &te) {
		return writeResponse(f.out, req.ID, nil, &RPCError{Code: ErrCodeServer, Message: te.Message, Data: te})
	}
	return writeResponse(f.out, req.ID, nil, &RPCError{Code: ErrCodeServer, Message: err.Error()})
}

// readable checks that the SDK can read line, which ends its session when
// it cannot, and returns its messages.
func (f *front) readable(line []byte) ([]jsonrpc.Message, error) {
	raws := []json.RawMessage{line}
	if line[0] == '[' {
		// A fresh slice: unmarshalling into raws would write over line.
		var batch []json.RawMessage
		if err := json.Unmarshal(line, &batch); err != nil {
			return nil, err
		}
		raws = batch
		if len(raws) == 0 {
			return nil, errors.New("empty batch")
		}
		if f.batchesRefused() {
			return nil, errors.New("JSON-RPC batches are served only on a session initialized with MCP 2024-11-05 or 2025-03-26")
		}
	}
	msgs := make([]jsonrpc.Message, 0, len(raws))
	for _, raw := range raws {
		msg, err := jsonrpc.DecodeMessage(raw)
		if err != nil {
			return nil, err
		}
		msgs = append(msgs, msg)
	}
	return msgs, nil
}

// batchesRefused reports whether the session takes no JSON-RPC batch: only
// one initialized with 2024-11-05 or 2025-03-26 does. It is the version the
// front saw the SDK answer the initialize with.
func (f *front) batchesRefused() bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.version != "2024-11-05" && f.version != "2025-03-26"
}

// callIDs is the ids of the requests among msgs.
func callIDs(msgs []jsonrpc.Message) []jsonrpc.ID {
	var ids []jsonrpc.ID
	for _, m := range msgs {
		if req, ok := m.(*jsonrpc.Request); ok && req.IsCall() {
			ids = append(ids, req.ID)
		}
	}
	return ids
}

// beforeSession handles a line read before the connection's session is
// made: it answers a ping, holds a notification and drops a client
// response (no request of ours is out yet), so that the request that
// follows decides how the session starts. done is false for a line that
// makes the session.
func (f *front) beforeSession(line []byte, msgs []jsonrpc.Message) (done bool, err error) {
	if len(msgs) != 1 {
		return false, nil
	}
	if _, ok := msgs[0].(*jsonrpc.Response); ok {
		return true, nil
	}
	req, ok := msgs[0].(*jsonrpc.Request)
	if !ok {
		return false, nil
	}
	if !req.IsCall() {
		if len(f.held) < maxHeld {
			f.held = append(f.held, bytes.Clone(line))
		}
		return true, nil
	}
	if req.Method != methodPing || !needsPreFill(line) {
		return false, nil // a 2026-07-28 ping is the SDK's to refuse
	}
	if !f.gate.Begin() {
		return true, WriteError(f.out, req.ID.Raw(), ErrCodeRestarting, RestartingMessage)
	}
	defer f.gate.End()
	return true, writeResponse(f.out, req.ID.Raw(), struct{}{}, nil)
}

// awaitInitialize notes an initialize line while the session has no
// version yet, and returns a channel closed once the SDK answers it; nil
// for any other line.
func (f *front) awaitInitialize(msgs []jsonrpc.Message) <-chan struct{} {
	if len(msgs) != 1 {
		return nil
	}
	req, ok := msgs[0].(*jsonrpc.Request)
	if !ok || !req.IsCall() || req.Method != methodInitialize {
		return nil
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.version != "" {
		return nil
	}
	f.initID, f.initDone = req.ID, make(chan struct{})
	return f.initDone
}

// sawAnswers takes the negotiated version from the SDK's answer to the
// initialize in flight; an initialize it refused leaves none.
func (f *front) sawAnswers(resps []*jsonrpc.Response) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.initDone == nil {
		return
	}
	for _, r := range resps {
		if r.ID != f.initID {
			continue
		}
		if r.Error == nil {
			var res struct {
				ProtocolVersion string `json:"protocolVersion"`
			}
			if json.Unmarshal(r.Result, &res) == nil {
				f.version = res.ProtocolVersion
			}
		}
		close(f.initDone)
		f.initDone = nil
		return
	}
}

// refuse answers a line the SDK cannot read with an invalid request error,
// with its id as sent, unless it is a notification.
func (f *front) refuse(line []byte, err error) error {
	var r struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	_ = json.Unmarshal(line, &r) // a batch or another value: no id
	var id any
	if len(r.ID) > 0 && string(r.ID) != "null" {
		id = r.ID
	} else if r.Method != "" {
		return nil // a notification gets no answer
	}
	return writeResponse(f.out, id, nil, &RPCError{Code: rpcErrInvalidRequest, Message: "invalid request: " + err.Error()})
}

// connect makes the connection's SDK session; line is its first request.
// The notifications held before it are handed to it first, in order.
func (f *front) connect(ctx context.Context, line []byte) error {
	var opts *mcp.ServerSessionOptions
	if f.preFill(line) {
		opts = &mcp.ServerSessionOptions{State: preFilledState()}
		f.mu.Lock()
		f.version = reconnectProtocolVersion
		f.mu.Unlock()
	}
	pr, pw := io.Pipe()
	t := &mcp.IOTransport{Reader: pr, Writer: sdkWriter{f}, MaxLineLength: MaxMessageBytes}
	ss, err := f.s.sdkServer(f.sess, f.gate).Connect(ctx, t, opts)
	if err != nil {
		_ = pr.Close()
		return fmt.Errorf("mcp: start the session: %w", err)
	}
	f.ss, f.pw, f.ended = ss, pw, make(chan struct{})
	go func() {
		_ = ss.Wait()
		close(f.ended)
	}()
	held := f.held
	f.held = nil
	for _, n := range held {
		if err := f.pipe(n); err != nil {
			return err
		}
	}
	return nil
}

// pipe hands line to the session.
func (f *front) pipe(line []byte) error {
	msg := make([]byte, 0, len(line)+1)
	msg = append(append(msg, line...), '\n')
	if _, err := f.pw.Write(msg); err != nil {
		return errSessionEnded
	}
	return nil
}

// awaitAnswers waits, after a read failed on its deadline, until no request
// handed to the session is pending; false when none was, or the session or
// ctx ended first.
func (f *front) awaitAnswers(ctx context.Context) bool {
	if f.ss == nil || !f.pending.busy() {
		return false
	}
	return f.pending.drain(ctx, f.ended)
}

// close ends the connection once every request handed to the SDK is
// answered, or ctx is done.
func (f *front) close(ctx context.Context) {
	if f.ss == nil {
		return
	}
	_ = f.pending.drain(ctx, f.ended)
	_ = f.pw.Close()
	select {
	case <-f.ended:
	case <-ctx.Done():
		_ = f.ss.Close()
		<-f.ended
	}
}

// preFilledState is the state of a session that starts as if the client
// had sent initialize and notifications/initialized.
func preFilledState() *mcp.ServerSessionState {
	return &mcp.ServerSessionState{
		InitializeParams: &mcp.InitializeParams{
			ProtocolVersion: reconnectProtocolVersion,
			ClientInfo:      &mcp.Implementation{Name: "unknown", Version: "0"},
		},
		InitializedParams:         &mcp.InitializedParams{},
		NegotiatedProtocolVersion: reconnectProtocolVersion,
	}
}

// isInitialize reports whether line is an initialize request.
func isInitialize(line []byte) bool {
	req, ok := RequestOf(line)
	return ok && req.Method == methodInitialize
}

// metaProtocolVersion is the _meta key under which a 2026-07-28 request
// carries its protocol version; such a request needs no initialize.
const metaProtocolVersion = "io.modelcontextprotocol/protocolVersion"

// needsPreFill reports whether a session whose first request is line must
// start as if initialize had been answered: the shim forwards the client's
// next request to an engine that restarted without sending initialize
// again. Only an initialize and a 2026-07-28 request start a session of
// their own.
func needsPreFill(line []byte) bool {
	if isInitialize(line) {
		return false
	}
	var r struct {
		Params struct {
			Meta map[string]json.RawMessage `json:"_meta"`
		} `json:"params"`
	}
	if json.Unmarshal(line, &r) != nil {
		return true
	}
	_, versioned := r.Params.Meta[metaProtocolVersion]
	return !versioned
}

// cancelledID is the id of the request m cancels when it is a
// notifications/cancelled, decoded as the SDK decodes it.
func cancelledID(m jsonrpc.Message) (jsonrpc.ID, bool) {
	req, ok := m.(*jsonrpc.Request)
	if !ok || req.IsCall() || req.Method != "notifications/cancelled" {
		return jsonrpc.ID{}, false
	}
	var p struct {
		RequestID any `json:"requestId"`
	}
	dec := json.NewDecoder(bytes.NewReader(req.Params))
	dec.UseNumber()
	if dec.Decode(&p) != nil {
		return jsonrpc.ID{}, false
	}
	id, err := jsonrpc.MakeID(p.RequestID)
	if err != nil || !id.IsValid() {
		return jsonrpc.ID{}, false
	}
	return id, true
}

// lockedWriter writes whole lines to w, one writer at a time.
type lockedWriter struct {
	mu sync.Mutex
	w  io.Writer
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// sdkWriter is the SDK session's side of out: each line it writes answers
// pending requests. They are forgotten before the line is written, so a
// client may reuse an id as soon as it reads the answer; wrote hears of
// them after. Closing it leaves out open.
type sdkWriter struct{ f *front }

func (w sdkWriter) Write(p []byte) (int, error) {
	resps := w.f.pending.answered(p)
	w.f.sawAnswers(resps)
	n, err := w.f.out.Write(p)
	if w.f.wrote != nil {
		w.f.wrote(resps)
	}
	return n, err
}

func (sdkWriter) Close() error { return nil }
