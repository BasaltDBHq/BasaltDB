package mcpserver

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
)

// maxCancelled bounds how many cancelled ids a connection remembers.
const maxCancelled = 1024

// pendingIDs holds the requests a connection handed the SDK that are not
// answered yet, by id as the SDK decodes it (an integer id stays exact, a
// fractional one is truncated, as jsonrpc.MakeID does), so the connection
// does not end before they are answered. A cancelled request is no longer
// waited for, but its id stays refused while the SDK may still hold it: on
// 2026-07-28 the SDK never answers it.
type pendingIDs struct {
	mu        sync.Mutex
	ids       map[jsonrpc.ID]struct{}
	cancelled map[jsonrpc.ID]struct{}
	order     []jsonrpc.ID  // cancelled ids, oldest first
	none      chan struct{} // closed while ids is empty
}

func newPendingIDs() *pendingIDs {
	none := make(chan struct{})
	close(none)
	return &pendingIDs{ids: map[jsonrpc.ID]struct{}{}, cancelled: map[jsonrpc.ID]struct{}{}, none: none}
}

// errIDInUse refuses a request whose id is already in flight.
var errIDInUse = errors.New("request id already in use")

// add holds ids, the requests of one line, or holds none of them when one
// is repeated in it or still in flight on the connection.
func (p *pendingIDs) add(ids []jsonrpc.ID) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	seen := make(map[jsonrpc.ID]bool, len(ids))
	for _, id := range ids {
		_, pending := p.ids[id]
		_, cancelled := p.cancelled[id]
		if seen[id] || pending || cancelled {
			return fmt.Errorf("%w: %v", errIDInUse, id.Raw())
		}
		seen[id] = true
	}
	if len(ids) > 0 && len(p.ids) == 0 {
		p.none = make(chan struct{})
	}
	for _, id := range ids {
		p.ids[id] = struct{}{}
	}
	return nil
}

// done forgets the request with id: it was answered.
func (p *pendingIDs) done(id jsonrpc.ID) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.cancelled, id)
	p.removeLocked(id)
}

// cancel stops waiting for the request with id, which the client gave up
// on, and keeps its id refused.
func (p *pendingIDs) cancel(id jsonrpc.ID) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.ids[id]; !ok {
		return
	}
	p.removeLocked(id)
	if len(p.order) >= maxCancelled {
		delete(p.cancelled, p.order[0])
		p.order = p.order[1:]
	}
	p.cancelled[id] = struct{}{}
	p.order = append(p.order, id)
}

func (p *pendingIDs) removeLocked(id jsonrpc.ID) {
	if _, ok := p.ids[id]; !ok {
		return
	}
	delete(p.ids, id)
	if len(p.ids) == 0 {
		close(p.none)
	}
}

// answered forgets the requests line answers: a response, or a batch of
// them. It returns the responses it read.
func (p *pendingIDs) answered(line []byte) []*jsonrpc.Response {
	var out []*jsonrpc.Response
	for _, m := range messagesOf(line) {
		msg, err := jsonrpc.DecodeMessage(m)
		if err != nil {
			continue
		}
		if r, ok := msg.(*jsonrpc.Response); ok {
			p.done(r.ID)
			out = append(out, r)
		}
	}
	return out
}

// busy reports whether a request is pending.
func (p *pendingIDs) busy() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.ids) > 0
}

// drain waits until no request is pending, ended is closed, or ctx is
// done; true when none is pending.
func (p *pendingIDs) drain(ctx context.Context, ended <-chan struct{}) bool {
	p.mu.Lock()
	none := p.none
	p.mu.Unlock()
	select {
	case <-none:
		return true
	case <-ended:
		return false
	case <-ctx.Done():
		return false
	}
}

// messagesOf is the messages of line: the entries of a batch, or line.
func messagesOf(line []byte) []json.RawMessage {
	var batch []json.RawMessage
	if json.Unmarshal(line, &batch) == nil {
		return batch
	}
	return []json.RawMessage{line}
}
