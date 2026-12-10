package bothost

import (
	"sync"

	"github.com/basaltdbhq/basaltdb/internal/core/bothostspec"
)

// Checker is a bot computer adapter: the port, and why a computer is not
// one, which basalt init --remote acts on (Muse is one).
type Checker interface {
	bothostspec.BotHosts
	Check() (bothostspec.Host, error)
}

// Process is the recognized bot computer one process runs on
// (contract/setup.md, the bot computer section), or the zero Host. It is
// decided at the process's first ask and kept for the life of the process:
// an upgraded binary no longer matches the running one, which a later ask
// would read as no recognized computer. Only Check changes it, when basalt
// init --remote's own repairs made the computer one after the first ask (a
// fresh bot computer has no engine folder yet).
type Process struct {
	adapter Checker
	mu      sync.Mutex
	asked   bool
	host    bothostspec.Host
}

// NewProcess is the process's bot computer, asked through adapter.
func NewProcess(adapter Checker) *Process { return &Process{adapter: adapter} }

// Host is the recognized bot computer this process runs on, or the zero
// Host.
func (p *Process) Host() bothostspec.Host {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.asked {
		p.host, _ = p.adapter.Recognize()
		p.asked = true
	}
	return p.host
}

// Check is the adapter's Check. A recognized host becomes the process's
// from then on.
func (p *Process) Check() (bothostspec.Host, error) {
	h, err := p.adapter.Check()
	if err == nil {
		p.mu.Lock()
		p.host, p.asked = h, true
		p.mu.Unlock()
	}
	return h, err
}

// EngineConfig is the recognized bot computer's engine config, root's
// second config path; "" when none is recognized.
func (p *Process) EngineConfig() string {
	if h := p.Host(); h.Recognized() {
		return h.ConfigPath()
	}
	return ""
}
