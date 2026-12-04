package pgdial

import (
	"context"
	"net"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
)

// relaySweepEvery is how often RetireRelayIdle looks at the pool's idle
// connections: twice in the RelayRetireBeforeExpiry window.
const relaySweepEvery = RelayRetireBeforeExpiry / 2

// idleRetiring reports whether c, a pooled connection through the relay,
// carried no bytes for RelayConnIdleTime at now.
func idleRetiring(c net.Conn, now time.Time) bool {
	rc := relayConnOf(c)
	if rc == nil {
		return false
	}
	return now.Sub(time.Unix(0, rc.active.Load())) >= RelayConnIdleTime
}

// RetireRelayIdle retires the idle connections of pool, a relay pool made
// with ApplyRelayPool, until ctx ends. The pool looks at a connection's
// grant only when it hands the connection out or takes it back, so one
// that sits idle through the last minute before its grant's exp is closed
// by the relay at the exp, and the next statement finds it dead. Every
// relaySweepEvery this takes the idle connections, which drops those due
// by their grant (the pool's PrepareConn) and those idle for
// RelayConnIdleTime, and gives the rest back. Giving a connection back
// resets the pool's own idle clock, so the idle limit is read from the
// bytes on the socket here instead.
func RetireRelayIdle(ctx context.Context, pool *pgxpool.Pool) {
	t := time.NewTicker(relaySweepEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			sweepRelayIdle(ctx, pool, time.Now())
		}
	}
}

func sweepRelayIdle(ctx context.Context, pool *pgxpool.Pool, now time.Time) {
	for _, c := range pool.AcquireAllIdle(ctx) {
		if idleRetiring(c.Conn().PgConn().Conn(), now) {
			_ = c.Hijack().Close(ctx)
			continue
		}
		c.Release()
	}
}
