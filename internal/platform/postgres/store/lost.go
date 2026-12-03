package store

import (
	"context"
	"errors"
	"io"
	"net"
	"syscall"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"

	"github.com/basaltdbhq/basaltdb/internal/platform/postgres/pgdial"
)

// connectionLost reports whether err is a connection that died under a
// statement: a read then runs once more on another connection, a write
// never. Through the database relay, the relay closes every connection at
// its grant's exp; pgx mostly reports that as pgconn.ErrConnClosed, which
// is lost. Where the relay's close itself surfaces, GRANT_EXPIRED (expiry,
// or a revoke) is lost too and any other close code is not. A dial the
// relay refused is a connect error, never run again.
func connectionLost(err error) bool {
	var (
		pe *pgconn.PgError
		ce *pgconn.ConnectError
		rc *pgdial.RelayClosedError
		ne net.Error
	)
	if errors.As(err, &ce) {
		return false
	}
	if errors.As(err, &rc) {
		return rc.GrantExpired()
	}
	switch {
	case err == nil, errors.As(err, &pe), errors.As(err, &ce),
		errors.Is(err, context.Canceled), errors.Is(err, context.DeadlineExceeded), pgconn.Timeout(err):
		return false
	case errors.Is(err, pgconn.ErrConnClosed), errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, net.ErrClosed),
		errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.ECONNABORTED), errors.Is(err, syscall.EPIPE):
		return true
	case errors.As(err, &ne):
		return !ne.Timeout()
	}
	return false
}

// seenTx is a read's transaction that notes when a row of any of its
// statements arrives, so the read is never run again after part of a
// result came back (Reader.readOnce).
type seenTx struct {
	pgx.Tx
	seen *bool
}

func (t seenTx) Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error) {
	rows, err := t.Tx.Query(ctx, sql, args...)
	if err != nil {
		return nil, err
	}
	return seenRows{Rows: rows, seen: t.seen}, nil
}

// QueryRow counts as seen before it runs: its row cannot be watched, and a
// read that may have had one is not run again.
func (t seenTx) QueryRow(ctx context.Context, sql string, args ...any) pgx.Row {
	*t.seen = true
	return t.Tx.QueryRow(ctx, sql, args...)
}

func (t seenTx) Begin(ctx context.Context) (pgx.Tx, error) {
	tx, err := t.Tx.Begin(ctx)
	if err != nil {
		return nil, err
	}
	return seenTx{Tx: tx, seen: t.seen}, nil
}

type seenRows struct {
	pgx.Rows
	seen *bool
}

// Unwrap is the rows seenRows notes, so resultsize.Rows sees rows that
// already charge the call's budget and does not charge them again.
func (r seenRows) Unwrap() pgx.Rows { return r.Rows }

func (r seenRows) Next() bool {
	if !r.Rows.Next() {
		return false
	}
	*r.seen = true
	return true
}
