package engine

// WithPeerUID replaces how the peer uid is read (tests).
func (e *Engine) WithPeerUID(f PeerUIDFunc) *Engine {
	e.peerUID = f
	return e
}
