package mcpserver

import (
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

// errSessionEnded is returned for a line the connection's SDK session
// ended before it could read.
var errSessionEnded = errors.New("mcp: the session ended")

// front reads the lines of one connection. It answers the hello and the
// methods beside MCP itself, and the lines the SDK cannot read, and hands
// every other line to the connection's go-sdk session, made on the first
// one.
type front struct {
	s    *Server
	gate Gate
	sess *session
	// negotiates is true when the connection starts with the shim's hello
	// (Serve), false for ServeLine.
	negotiates bool
	shim       Hello
	// preFill says whether the session made for line, the connection's
	// first MCP message, starts as if initialize had been answered.
	preFill func(line []byte) bool

	out     *lockedWriter
	pending *pendingIDs

	// version is the protocol version the session negotiated, "" before
	// it did.
	version string
	ss      *mcp.ServerSession
	pw      *io.PipeWriter
	ended   chan struct{} // closed when ss ends
}

func (s *Server) newFront(out io.Writer, gate Gate) *front {
	return &front{s: s, gate: gate, sess: &session{}, negotiates: true, preFill: needsPreFill, out: &lockedWriter{w: out}, pending: newPendingIDs()}
}

// line handles one inbound line.
func (f *front) line(ctx context.Context, line []byte) error {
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
	ids, err := f.readable(line)
	if err != nil {
		return f.refuse(line, err)
	}
	if f.ss == nil {
		if err := f.connect(ctx, line); err != nil {
			return err
		}
	}
	if f.version == "" && isInitialize(line) {
		var p struct {
			ProtocolVersion string `json:"protocolVersion"`
		}
		req, _ := RequestOf(line)
		_ = json.Unmarshal(req.Params, &p)
		f.version = negotiated(p.ProtocolVersion)
	}
	for _, id := range ids {
		f.pending.add(id)
	}
	if id, ok := cancelledID(line); ok {
		f.pending.remove(id) // the client gave up on it
	}
	msg := make([]byte, 0, len(line)+1)
	msg = append(append(msg, line...), '\n')
	if _, err := f.pw.Write(msg); err != nil {
		return errSessionEnded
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
// it cannot, and returns the ids of the requests in it.
func (f *front) readable(line []byte) (ids []string, err error) {
	msgs := []json.RawMessage{line}
	if line[0] == '[' {
		if err := json.Unmarshal(line, &msgs); err != nil {
			return nil, err
		}
		if len(msgs) == 0 {
			return nil, errors.New("empty batch")
		}
		if v, ok := f.batchesRefused(); ok {
			return nil, fmt.Errorf("JSON-RPC batches are not part of MCP %s", v)
		}
	}
	for _, raw := range msgs {
		msg, err := jsonrpc.DecodeMessage(raw)
		if err != nil {
			return nil, err
		}
		if req, ok := msg.(*jsonrpc.Request); ok && req.IsCall() {
			raw, err := json.Marshal(req.ID.Raw())
			if err != nil {
				return nil, err
			}
			ids = append(ids, string(raw))
		}
	}
	return ids, nil
}

// batchesRefused reports the session's protocol version when it is one
// without JSON-RPC batches (2025-06-18 and later). It is the version the
// front saw negotiated, not the SDK's, which may not have read the
// initialize yet.
func (f *front) batchesRefused() (string, bool) {
	switch f.version {
	case "", "2024-11-05", "2025-03-26":
		return "", false
	}
	return f.version, true
}

// negotiated is the version an initialize asking for requested settles on,
// as the SDK negotiates it.
func negotiated(requested string) string {
	switch requested {
	case "2024-11-05", "2025-03-26", "2025-06-18", reconnectProtocolVersion:
		return requested
	}
	return reconnectProtocolVersion
}

// refuse answers a line the SDK cannot read with an invalid request error,
// unless it is a notification.
func (f *front) refuse(line []byte, err error) error {
	var r struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	_ = json.Unmarshal(line, &r) // a batch or another value: no id
	var id any
	if v, ok := canonicalID(r.ID); ok {
		id = json.RawMessage(v)
	} else if r.Method != "" {
		return nil // a notification gets no answer
	}
	return writeResponse(f.out, id, nil, &RPCError{Code: rpcErrInvalidRequest, Message: "invalid request: " + err.Error()})
}

// connect makes the connection's SDK session; line is its first message.
func (f *front) connect(ctx context.Context, line []byte) error {
	var opts *mcp.ServerSessionOptions
	if f.preFill(line) {
		opts = &mcp.ServerSessionOptions{State: preFilledState()}
		f.version = reconnectProtocolVersion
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
	return nil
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
	return ok && req.Method == "initialize"
}

// metaProtocolVersion is the _meta key under which a 2026-07-28 request
// carries its protocol version; such a request needs no initialize.
const metaProtocolVersion = "io.modelcontextprotocol/protocolVersion"

// needsPreFill reports whether a session whose first message is line must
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

// cancelledID is the id of the request a notifications/cancelled line
// cancels.
func cancelledID(line []byte) (string, bool) {
	var n struct {
		Method string `json:"method"`
		Params struct {
			RequestID json.RawMessage `json:"requestId"`
		} `json:"params"`
	}
	if json.Unmarshal(line, &n) != nil || n.Method != "notifications/cancelled" {
		return "", false
	}
	return canonicalID(n.Params.RequestID)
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
// pending requests. Closing it leaves out open.
type sdkWriter struct{ f *front }

func (w sdkWriter) Write(p []byte) (int, error) {
	n, err := w.f.out.Write(p)
	w.f.pending.answered(p)
	return n, err
}

func (sdkWriter) Close() error { return nil }
