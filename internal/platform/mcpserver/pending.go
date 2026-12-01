package mcpserver

import (
	"context"
	"encoding/json"
	"sync"
)

// pendingIDs counts the requests a connection handed the SDK that are not
// answered yet, by id in the canonical JSON spelling, so the connection
// does not end before they are answered.
type pendingIDs struct {
	mu   sync.Mutex
	ids  map[string]int
	none chan struct{} // closed while ids is empty
}

func newPendingIDs() *pendingIDs {
	none := make(chan struct{})
	close(none)
	return &pendingIDs{ids: map[string]int{}, none: none}
}

func (p *pendingIDs) add(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if len(p.ids) == 0 {
		p.none = make(chan struct{})
	}
	p.ids[id]++
}

// remove forgets one request with id; it does nothing for an id it does
// not hold.
func (p *pendingIDs) remove(id string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	n, ok := p.ids[id]
	if !ok {
		return
	}
	if n > 1 {
		p.ids[id] = n - 1
		return
	}
	delete(p.ids, id)
	if len(p.ids) == 0 {
		close(p.none)
	}
}

// answered forgets the requests line answers: a response, or a batch of
// them.
func (p *pendingIDs) answered(line []byte) {
	for _, m := range messagesOf(line) {
		var r struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if json.Unmarshal(m, &r) != nil || r.Method != "" {
			continue
		}
		if id, ok := canonicalID(r.ID); ok {
			p.remove(id)
		}
	}
}

// drain waits until no request is pending, ended is closed, or ctx is
// done.
func (p *pendingIDs) drain(ctx context.Context, ended <-chan struct{}) error {
	p.mu.Lock()
	none := p.none
	p.mu.Unlock()
	select {
	case <-none:
		return nil
	case <-ended:
		return nil
	case <-ctx.Done():
		return ctx.Err()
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

// canonicalID is raw in its canonical JSON spelling; ok is false for a
// missing or null id.
func canonicalID(raw json.RawMessage) (string, bool) {
	var v any
	if len(raw) == 0 || json.Unmarshal(raw, &v) != nil || v == nil {
		return "", false
	}
	out, err := json.Marshal(v)
	if err != nil {
		return "", false
	}
	return string(out), true
}
