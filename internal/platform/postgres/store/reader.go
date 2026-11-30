// Package postgres is the Postgres store adapter: it runs an agent's
// statements on that agent's scoped Postgres credential. Agent SQL is run
// as given, with bound parameters, never rewritten; the engine's policy
// (internal/platform/postgres/pgstatement) has already allowed it.
package store

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgtype"

	"github.com/basaltdbhq/basaltdb/internal/core/action"
	"github.com/basaltdbhq/basaltdb/internal/core/budget"
	"github.com/basaltdbhq/basaltdb/internal/platform/postgres/agentcatalog"
	"github.com/basaltdbhq/basaltdb/internal/platform/postgres/guard"
	"github.com/basaltdbhq/basaltdb/internal/platform/postgres/pgstatement"
	"github.com/basaltdbhq/basaltdb/internal/platform/postgres/resultsize"
	"github.com/basaltdbhq/basaltdb/internal/platform/postgres/wiretime"
)

// maxMessageBytes bounds one message from Postgres on an agent connection
// (pgx MaxProtocolMessageBodyLen): a row of budget.MaxBytes of values plus
// its framing (a length per column). pgx refuses a longer message before it
// reads its body, so a row too large for a result is never buffered.
const maxMessageBytes = budget.MaxBytes + messageSlack

// messageSlack covers a row message's framing: 2 bytes for the column
// count and 4 per column, for at most Postgres's 1664 result columns.
const messageSlack = 64 << 10

// Pool is the part of a pgx pool the reader needs.
type Pool interface {
	BeginTx(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error)
}

// Reader runs reads for one agent.
type Reader struct {
	pool   Pool
	limits action.Limits
	now    func() time.Time
}

// NewReader returns a reader on pool with limits. Every read runs pinned
// (guard.PinSession), so values print the same whatever the session's
// TimeZone or styles. It panics on a nil pool.
func NewReader(pool Pool, limits action.Limits, now func() time.Time) *Reader {
	if pool == nil || now == nil {
		panic("postgres: pool and clock required")
	}
	return &Reader{pool: guard.PinnedBeginner{TxBeginner: pool}, limits: limits, now: now}
}

// setTimeout sets the time limit for the current transaction only:
// transaction-local, so it cannot leak through a transaction pooler.
func setTimeout(ctx context.Context, tx pgx.Tx, limits action.Limits) error {
	return setStatementTimeout(ctx, tx, limits.StatementTimeout)
}

// readRaw is Read before MapError.
func (r *Reader) readRaw(ctx context.Context, sql string, params []any, stmt action.Statement) (action.ReadResult, error) {
	start := r.now()
	res, retry, err := r.readOnce(ctx, sql, params, stmt)
	if err != nil && retry && ctx.Err() == nil {
		res, _, err = r.readOnce(ctx, sql, params, stmt)
	}
	if err != nil {
		return action.ReadResult{}, err
	}
	res.Duration = r.now().Sub(start)
	return res, nil
}

// readOnce runs the read once, in its own read-only transaction. retry is
// true when it failed because its connection was lost before any row of
// the agent's statement arrived (connectionLost): a connection that died
// while the machine slept or was paused. Only then does readRaw run it
// once more, on another connection of the pool (the lost one is closed and
// never handed out again). The transaction is read-only and the agent's
// statement can call only side-effect-free functions, so running it again
// changes nothing. A write is never run again: it does not come here.
//
// The deferred check sets retry for every return; the returns below leave
// it false.
func (r *Reader) readOnce(ctx context.Context, sql string, params []any, stmt action.Statement) (res action.ReadResult, retry bool, err error) {
	// A statement without row sources (an aggregate, or one this store did
	// not check) reads without versions.
	sources, _ := stmt.Handle.([]pgstatement.RowSource)
	var seen bool
	defer func() {
		retry = err != nil && !seen && connectionLost(err)
	}()
	begun, err := r.pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		return action.ReadResult{}, retry, err
	}
	// The agent's statements run on tx, which notes their first row. The
	// guarded-table lookup runs on begun: its rows are the engine's own
	// catalog rows, and reading them again on a retry is harmless.
	tx := seenTx{Tx: begun, seen: &seen}
	// A read-only transaction has nothing to commit; rollback ends it.
	defer func() { _ = begun.Rollback(context.WithoutCancel(ctx)) }()
	if err = setTimeout(ctx, begun, r.limits); err != nil {
		return action.ReadResult{}, retry, err
	}

	res, ok, err := r.readVersioned(ctx, tx, begun, sql, params, sources)
	if err != nil {
		return action.ReadResult{}, retry, err
	}
	if !ok {
		res.Columns, res.Rows, _, err = runText(ctx, tx, sql, params, r.limits.ReadRowLimit, 0)
		if err != nil {
			return action.ReadResult{}, retry, err
		}
	}
	return res, retry, nil
}

// readVersioned runs the statement with version columns under a savepoint
// of tx, after looking up its guarded sources on catalog (the same
// transaction, its rows not noted as the agent's).
// ok is false when no source is a guarded table, or the rewritten
// statement failed to plan (a class 42 error) and was rolled back: the
// caller then runs the original.
func (r *Reader) readVersioned(ctx context.Context, tx, catalog pgx.Tx, sql string, params []any, sources []pgstatement.RowSource) (action.ReadResult, bool, error) {
	versioned, oids, err := guardedSources(ctx, catalog, sources)
	if err != nil || len(versioned) == 0 {
		return action.ReadResult{}, false, err
	}
	rewritten, err := pgstatement.WithRowVersions(sql, versioned)
	if err != nil {
		return action.ReadResult{}, false, nil //nolint:nilerr // no row identity: read without versions
	}
	sp, err := tx.Begin(ctx)
	if err != nil {
		return action.ReadResult{}, false, err
	}
	cols, rows, extras, err := runText(ctx, sp, rewritten, params, r.limits.ReadRowLimit, len(versioned)*pgstatement.VersionColumns)
	var pe *pgconn.PgError
	if errors.As(err, &pe) && strings.HasPrefix(pe.Code, sqlStateClassSyntaxOrAccess) {
		return action.ReadResult{}, false, sp.Rollback(ctx)
	}
	if err != nil {
		return action.ReadResult{}, false, err
	}
	if err := sp.Commit(ctx); err != nil {
		return action.ReadResult{}, false, err
	}
	return action.ReadResult{Columns: cols, Rows: rows, Versions: rowVersions(extras, oids)}, true, nil
}

// sqlStateClassSyntaxOrAccess is SQLSTATE class 42: syntax error or access
// rule violation, what a rewritten statement the shape check missed fails with.
const sqlStateClassSyntaxOrAccess = "42"

// guardedSources keeps the sources that are guarded tables the agent can
// read, with their primary keys and table oids, in order.
func guardedSources(ctx context.Context, tx pgx.Tx, sources []pgstatement.RowSource) ([]pgstatement.Versioned, []uint32, error) {
	if len(sources) == 0 {
		return nil, nil, nil
	}
	names := make([]string, 0, len(sources))
	for _, s := range sources {
		names = append(names, s.RegName())
	}
	guarded, err := guard.ResolveGuarded(ctx, tx, names)
	if err != nil {
		return nil, nil, err
	}
	var versioned []pgstatement.Versioned
	var oids []uint32
	for _, s := range sources {
		g, ok := guarded[s.RegName()]
		if !ok {
			continue
		}
		versioned = append(versioned, pgstatement.Versioned{Source: s, PKCols: g.PKCols})
		oids = append(oids, g.OID)
	}
	return versioned, oids, nil
}

// rowVersions reads the version columns: per row, per source, the key
// (jsonb text) then xmin. A source with no row on this output row (an
// outer join) has a NULL xmin and is skipped.
func rowVersions(extras [][][]byte, oids []uint32) []action.RowVersion {
	var out []action.RowVersion
	for _, row := range extras {
		for i, oid := range oids {
			key, version := row[i*pgstatement.VersionColumns], row[i*pgstatement.VersionColumns+1]
			if version == nil {
				continue
			}
			out = append(out, action.RowVersion{Resource: agentcatalog.ResourceRef(oid), Key: json.RawMessage(key), Version: string(version)})
		}
	}
	return out
}

// runText runs one statement on tx with every result column in text format,
// so any type renders without a type-specific decoder, and returns its rows.
// The last extra columns are returned raw instead of in the rows. Past
// limit rows the statement is canceled instead of drained.
func runText(ctx context.Context, tx pgx.Tx, sql string, params []any, limit, extra int) ([]action.Column, []map[string]any, [][][]byte, error) {
	// The call's budget, or one of its own: the rows are charged as they are
	// read, whatever transaction they come from.
	ctx = budget.Ensure(ctx)
	queryCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	args := append([]any{pgx.QueryResultFormats{pgx.TextFormatCode}}, params...)
	raw, err := tx.Query(queryCtx, sql, args...)
	if err != nil {
		return nil, nil, nil, err
	}
	rows := resultsize.Rows(ctx, raw, cancel)
	defer rows.Close()

	fds := rows.FieldDescriptions()
	if len(fds) < extra {
		// No row description: the statement failed to plan (a column that
		// does not exist), and the error shows once the rows are closed.
		rows.Close()
		if err := rows.Err(); err != nil {
			return nil, nil, nil, err
		}
		return nil, nil, nil, fmt.Errorf("statement returned %d columns, fewer than its %d version columns", len(fds), extra)
	}
	visible := len(fds) - extra
	cols := columns(tx.Conn().TypeMap(), fds[:visible])
	out := []map[string]any{}
	var extras [][][]byte
	for rows.Next() {
		if len(out) == limit {
			cancel()
			return nil, nil, nil, action.ErrRowLimit
		}
		raw := rows.RawValues()
		out = append(out, rowValues(cols, fds, raw))
		if extra > 0 {
			extras = append(extras, cloneRaw(raw[visible:]))
		}
	}
	if err := rows.Err(); err != nil {
		return nil, nil, nil, rowOnWire(err, fds[:visible])
	}
	return cols, out, extras, nil
}

// rowOnWire is err, or for a row over the connection's message cap (pgx
// refused it before reading it) the row too large with the result's
// columns (CONTRACT.md, QUERY_TIMEOUT ROW_TOO_LARGE).
func rowOnWire(err error, fds []pgconn.FieldDescription) error {
	var me *pgproto3.ExceededMaxBodyLenErr
	if !errors.As(err, &me) {
		return err
	}
	return resultsize.RowTooLargeOnWire(me.ActualBodyLen, fds)
}

// cloneRaw copies raw values, which pgx reuses for the next row.
func cloneRaw(raw [][]byte) [][]byte {
	out := make([][]byte, len(raw))
	for i, v := range raw {
		if v != nil {
			out[i] = bytes.Clone(v)
		}
	}
	return out
}

// columns names the result columns. A repeated name (a join selecting two
// "id" columns) gets a "_2", "_3" suffix so no value is lost in the row
// object; the column list shows the key used.
func columns(tm *pgtype.Map, fds []pgconn.FieldDescription) []action.Column {
	seen := map[string]int{}
	cols := make([]action.Column, 0, len(fds))
	for _, fd := range fds {
		name := fd.Name
		seen[name]++
		if n := seen[name]; n > 1 {
			name = name + "_" + strconv.Itoa(n)
		}
		typ := "oid:" + strconv.FormatUint(uint64(fd.DataTypeOID), 10)
		if t, ok := tm.TypeForOID(fd.DataTypeOID); ok {
			typ = t.Name
		}
		col := action.Column{Name: name, Type: typ}
		if fd.TableOID != 0 {
			col.Ref = agentcatalog.FieldRef(fd.TableOID, int16(fd.TableAttributeNumber))
		}
		cols = append(cols, col)
	}
	return cols
}

func rowValues(cols []action.Column, fds []pgconn.FieldDescription, raw [][]byte) map[string]any {
	row := make(map[string]any, len(cols))
	for i, c := range cols {
		row[c.Name] = textValue(fds[i].DataTypeOID, raw[i])
	}
	return row
}

// textValue maps one text-format value to JSON: booleans and finite numbers
// as JSON values, json and jsonb inline, NULL as null, a timestamptz as RFC
// 3339 UTC with Z whatever the session's TimeZone, everything else as the
// string Postgres printed.
func textValue(oid uint32, raw []byte) any {
	if raw == nil {
		return nil
	}
	s := string(raw)
	switch oid {
	case pgtype.BoolOID:
		return s == "t"
	case pgtype.Int2OID, pgtype.Int4OID, pgtype.Int8OID, pgtype.OIDOID:
		return json.Number(s)
	case pgtype.Float4OID, pgtype.Float8OID, pgtype.NumericOID:
		if _, err := strconv.ParseFloat(s, 64); err != nil || s == "NaN" || s == "Infinity" || s == "-Infinity" {
			return s
		}
		return json.Number(s)
	case pgtype.TimestamptzOID:
		out, _ := wiretime.Text(s) // infinity and the like stay as printed
		return out
	case pgtype.JSONOID, pgtype.JSONBOID:
		return json.RawMessage(bytes.Clone(raw)) // pgx reuses raw for the next read on the connection
	}
	return s
}
