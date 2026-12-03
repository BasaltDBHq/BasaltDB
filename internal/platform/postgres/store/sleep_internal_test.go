package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgproto3"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/stretchr/testify/require"

	"github.com/basaltdbhq/basaltdb/internal/core/action"
	"github.com/basaltdbhq/basaltdb/internal/core/budget"
	"github.com/basaltdbhq/basaltdb/internal/platform/postgres/pgdial"
	"github.com/basaltdbhq/basaltdb/internal/platform/postgres/pgstatement"
	"github.com/basaltdbhq/basaltdb/internal/platform/postgres/resultsize"
)

// fakeAction is what the fake server does with one statement.
type fakeAction int

const (
	fakeAnswer   fakeAction = iota // answer it
	fakeDrop                       // close the connection, answering nothing
	fakeRowsDrop                   // send its row, then close the connection
)

// fakePG is a Postgres server, in memory, behind a pool's dial hook. Every
// connection logs in at once; a statement starting with "select" returns
// one int4 row, any other completes with no rows. plan decides, for the
// connection's number (1 is the first dialed) and the statement, whether to
// answer it. After sleep, every connection dialed before it stops
// answering and reads on, as one whose network path died in a laptop's
// sleep: its client waits until a timeout ends the wait.
type fakePG struct {
	plan func(conn int, sql string) fakeAction
	// rows is how many rows the agent's statement returns; 0 is one.
	rows int

	mu      sync.Mutex
	dials   int
	slept   int // connections dialed up to sleep hang
	counted map[string]int
}

func newFakePG(plan func(conn int, sql string) fakeAction) *fakePG {
	if plan == nil {
		plan = func(int, string) fakeAction { return fakeAnswer }
	}
	return &fakePG{plan: plan, counted: map[string]int{}}
}

// pool is a pool on the shared pool config (pgdial.PoolConfig) whose
// connections go to f.
func (f *fakePG) pool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	cfg, err := pgdial.PoolConfig("postgres://agent@fake.invalid:5432/app?sslmode=disable", nil)
	require.NoError(t, err)
	cfg.ConnConfig.DialFunc = f.dial
	cfg.ConnConfig.LookupFunc = func(context.Context, string) ([]string, error) { return []string{"192.0.2.1"}, nil }
	pool, err := pgxpool.NewWithConfig(context.Background(), cfg)
	require.NoError(t, err)
	t.Cleanup(pool.Close)
	return pool
}

func (f *fakePG) dial(context.Context, string, string) (net.Conn, error) {
	f.mu.Lock()
	f.dials++
	n := f.dials
	f.mu.Unlock()
	client, server := net.Pipe()
	go f.serve(n, server)
	return client, nil
}

func (f *fakePG) sleep() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.slept = f.dials
}

func (f *fakePG) asleep(conn int) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return conn <= f.slept
}

func (f *fakePG) dialCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.dials
}

// count is how many times a statement starting with prefix reached the
// server.
func (f *fakePG) count(prefix string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for sql, c := range f.counted {
		if strings.HasPrefix(sql, prefix) {
			n += c
		}
	}
	return n
}

// countContaining is how many times a statement containing part reached
// the server.
func (f *fakePG) countContaining(part string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for sql, c := range f.counted {
		if strings.Contains(sql, part) {
			n += c
		}
	}
	return n
}

func (f *fakePG) serve(n int, c net.Conn) {
	defer c.Close()
	be := pgproto3.NewBackend(c, c)
	if _, err := be.ReceiveStartupMessage(); err != nil {
		return
	}
	be.Send(&pgproto3.AuthenticationOk{})
	be.Send(&pgproto3.ParameterStatus{Name: "server_version", Value: "17.0"})
	be.Send(&pgproto3.BackendKeyData{ProcessID: uint32(n), SecretKey: []byte{0, 0, 0, 1}})
	be.Send(&pgproto3.ReadyForQuery{TxStatus: 'I'})
	if be.Flush() != nil {
		return
	}
	s := fakeSession{f: f, n: n, be: be, status: 'I'}
	for {
		msg, err := be.Receive()
		if err != nil {
			return
		}
		if _, ok := msg.(*pgproto3.Terminate); ok {
			return
		}
		if f.asleep(n) {
			continue // the path is gone: nothing comes back
		}
		if !s.handle(msg) || be.Flush() != nil {
			return
		}
	}
}

// fakeSession is one connection's state on the fake server.
type fakeSession struct {
	f      *fakePG
	n      int
	be     *pgproto3.Backend
	status byte
	sql    string // the extended protocol's statement
}

// handle answers msg; false closes the connection.
func (s *fakeSession) handle(msg pgproto3.FrontendMessage) bool {
	switch m := msg.(type) {
	case *pgproto3.Query:
		return s.statement(m.String, true)
	case *pgproto3.Parse:
		s.sql = m.Query
		s.be.Send(&pgproto3.ParseComplete{})
	case *pgproto3.Bind:
		s.be.Send(&pgproto3.BindComplete{})
	case *pgproto3.Describe:
		if isSelect(s.sql) {
			desc, _ := result(s.sql)
			s.be.Send(desc)
			break
		}
		s.be.Send(&pgproto3.NoData{})
	case *pgproto3.Execute:
		return s.statement(s.sql, false)
	case *pgproto3.Sync:
		s.be.Send(&pgproto3.ReadyForQuery{TxStatus: s.status})
	case *pgproto3.Close:
		s.be.Send(&pgproto3.CloseComplete{})
	}
	return true
}

// statement runs sql, sent simple (with its own description and
// ReadyForQuery) or extended.
func (s *fakeSession) statement(sql string, simple bool) bool {
	lower := strings.ToLower(strings.TrimSpace(sql))
	s.f.mu.Lock()
	s.f.counted[lower]++
	s.f.mu.Unlock()
	act := s.f.plan(s.n, lower)
	if act == fakeDrop {
		return false
	}
	switch {
	case lower == "" || strings.HasPrefix(lower, "--"):
		s.be.Send(&pgproto3.EmptyQueryResponse{})
	case isSelect(lower):
		desc, row := result(lower)
		if simple {
			s.be.Send(desc)
		}
		s.be.Send(row)
		for i := 1; i < s.f.rows && lower == agentRead; i++ {
			s.be.Send(row)
		}
		if act == fakeRowsDrop {
			_ = s.be.Flush()
			return false
		}
		s.be.Send(&pgproto3.CommandComplete{CommandTag: []byte("SELECT 1")})
	default:
		s.be.Send(&pgproto3.CommandComplete{CommandTag: []byte(strings.ToUpper(strings.Fields(lower)[0]))})
	}
	switch {
	case strings.HasPrefix(lower, "begin"), strings.HasPrefix(lower, "rollback to"):
		s.status = 'T'
	case strings.HasPrefix(lower, "commit"), strings.HasPrefix(lower, "rollback"):
		s.status = 'I'
	}
	if simple {
		s.be.Send(&pgproto3.ReadyForQuery{TxStatus: s.status})
	}
	return true
}

func isSelect(sql string) bool {
	return strings.HasPrefix(strings.ToLower(strings.TrimSpace(sql)), "select")
}

// result is a SELECT's description and its one row. The guard's lookup of
// guarded tables finds public.leads; the agent's statement rewritten with
// version columns (it reads xmin) returns them after its own column; any
// other SELECT returns one int4.
func result(sql string) (*pgproto3.RowDescription, *pgproto3.DataRow) {
	const (
		int4OID, int4Size = 23, 4
		textOID, oidOID   = 25, 26
		textArrayOID      = 1009
		jsonOID           = 114
		leadsOID          = "16384"
	)
	field := func(name string, oid uint32, size int16) pgproto3.FieldDescription {
		return pgproto3.FieldDescription{Name: []byte(name), DataTypeOID: oid, DataTypeSize: size, TypeModifier: -1}
	}
	sql = strings.ToLower(sql)
	switch {
	case strings.Contains(sql, "agent_guarded_tables"):
		desc := &pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{
			field("name", textOID, -1), field("table_name", textOID, -1),
			field("table_oid", oidOID, int4Size), field("pk_cols", textArrayOID, -1),
		}}
		return desc, &pgproto3.DataRow{Values: [][]byte{
			[]byte(`"public"."leads"`), []byte("public.leads"), []byte(leadsOID), []byte("{id}"),
		}}
	case strings.Contains(sql, "xmin"):
		return &pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{
			field("n", int4OID, int4Size), field("key", jsonOID, -1), field("version", textOID, -1),
		}}, &pgproto3.DataRow{Values: [][]byte{[]byte("1"), []byte(`{"id":1}`), []byte("777")}}
	}
	return &pgproto3.RowDescription{Fields: []pgproto3.FieldDescription{field("n", int4OID, int4Size)}},
		&pgproto3.DataRow{Values: [][]byte{[]byte("1")}}
}

// agentRead is the agent's statement in these tests: the fake server tells
// it apart from the engine's own SELECTs (set_config).
const agentRead = "select n from public.leads"

func dropAgentReadOnFirst(conn int, sql string) fakeAction {
	if conn == 1 && sql == agentRead {
		return fakeDrop
	}
	return fakeAnswer
}

// Every pool the engine builds checks an idle connection with a ping
// bounded by pgdial.PingTimeout. A connection whose network path died in
// sleep (it reads on, answers nothing) is found dead within that bound, and
// the next query runs on a fresh connection instead of waiting minutes for
// TCP to give up.
func TestPoolAfterSleepQueriesOnAFreshConnectionWithinThePingTimeout(t *testing.T) {
	t.Parallel()
	f := newFakePG(nil)
	pool := f.pool(t)
	require.Equal(t, pgdial.PingTimeout, pool.Config().PingTimeout)
	ctx := context.Background()

	var n int
	require.NoError(t, pool.QueryRow(ctx, "select 1").Scan(&n))
	require.Equal(t, 1, f.dialCount())

	f.sleep()
	time.Sleep(1100 * time.Millisecond) // pgx pings a connection idle for more than a second
	start := time.Now()
	require.NoError(t, pool.QueryRow(ctx, "select 1").Scan(&n))
	took := time.Since(start)
	require.GreaterOrEqual(t, f.dialCount(), 2, "the dead connection is discarded and a fresh one opened")
	require.GreaterOrEqual(t, took, pgdial.PingTimeout-100*time.Millisecond, "the ping waited for its bound")
	require.Less(t, took, 2*pgdial.PingTimeout, "not minutes: the ping does not wait for TCP")
}

// A read whose connection is lost before any row arrives runs once more on
// a fresh connection, and returns that run's rows.
func TestReadRetriesOnceWhenTheConnectionIsLostBeforeAnyRow(t *testing.T) {
	t.Parallel()
	f := newFakePG(dropAgentReadOnFirst)
	r := NewReader(f.pool(t), action.DefaultLimits(), time.Now)

	res, err := r.Read(context.Background(), agentRead, nil, action.Statement{})
	require.NoError(t, err)
	require.Equal(t, []map[string]any{{"n": json.Number("1")}}, res.Rows)
	require.Equal(t, 2, f.count(agentRead), "run once more")
	require.GreaterOrEqual(t, f.dialCount(), 2, "on a fresh connection")
}

// Lost at the transaction's first statement, the read runs once more too.
func TestReadRetriesOnceWhenTheConnectionIsLostAtBegin(t *testing.T) {
	t.Parallel()
	f := newFakePG(func(conn int, sql string) fakeAction {
		if conn == 1 && strings.HasPrefix(sql, "begin") {
			return fakeDrop
		}
		return fakeAnswer
	})
	r := NewReader(f.pool(t), action.DefaultLimits(), time.Now)

	_, err := r.Read(context.Background(), agentRead, nil, action.Statement{})
	require.NoError(t, err)
	require.Equal(t, 1, f.count(agentRead))
	require.GreaterOrEqual(t, f.dialCount(), 2)
}

// A read of a guarded table looks its table up first: those are the
// engine's own catalog rows, not the agent's, so a connection lost after the
// lookup and before the agent's statement returned a row still runs the
// read once more.
func TestReadOfAGuardedTableRetriesWhenLostAfterTheLookup(t *testing.T) {
	t.Parallel()
	f := newFakePG(func(conn int, sql string) fakeAction {
		if conn == 1 && strings.Contains(sql, "xmin") {
			return fakeDrop
		}
		return fakeAnswer
	})
	r := NewReader(f.pool(t), action.DefaultLimits(), time.Now)
	stmt := action.Statement{Handle: []pgstatement.RowSource{{Schema: "public", Name: "leads"}}}

	res, err := r.Read(context.Background(), agentRead, nil, stmt)
	require.NoError(t, err)
	require.Equal(t, []map[string]any{{"n": json.Number("1")}}, res.Rows)
	require.Len(t, res.Versions, 1, "read with versions on the second run")
	require.Equal(t, 2, f.count("select n.name"), "the lookup ran on each run")
	require.Equal(t, 2, f.countContaining("xmin"), "the agent's statement ran once more")
}

// Lost at the session pin or at the statement timeout, before the agent's
// statement was sent, the read runs once more too.
func TestReadRetriesOnceWhenTheConnectionIsLostAtThePinOrTheTimeout(t *testing.T) {
	t.Parallel()
	for _, at := range []string{"timezone", "statement_timeout"} {
		f := newFakePG(func(conn int, sql string) fakeAction {
			if conn == 1 && strings.Contains(sql, at) {
				return fakeDrop
			}
			return fakeAnswer
		})
		r := NewReader(f.pool(t), action.DefaultLimits(), time.Now)

		_, err := r.Read(context.Background(), agentRead, nil, action.Statement{})
		require.NoError(t, err, at)
		require.Equal(t, 1, f.count(agentRead), at)
		require.Equal(t, 2, f.countContaining(at), at)
	}
}

// The rows of a read are charged to the call's budget once each, through
// the transaction that notes them: a read that costs more than half of the
// budget and less than all of it succeeds, and one just over it is stopped
// (SIZE_LIMIT).
func TestReadChargesEachRowOnce(t *testing.T) {
	t.Parallel()
	const rows = 2
	desc, row := result(agentRead)
	fds := make([]pgconn.FieldDescription, 0, len(desc.Fields))
	for _, fd := range desc.Fields {
		fds = append(fds, pgconn.FieldDescription{Name: string(fd.Name), DataTypeOID: fd.DataTypeOID})
	}
	cost := int64(resultsize.RowCost(fds, row.Values))
	f := newFakePG(nil)
	f.rows = rows
	r := NewReader(resultsize.Budgeted(f.pool(t)), action.DefaultLimits(), time.Now)

	ctx := budget.WithMax(context.Background(), rows*cost+rows*cost/2)
	res, err := r.Read(ctx, agentRead, nil, action.Statement{})
	require.NoError(t, err)
	require.Len(t, res.Rows, rows)

	ctx = budget.WithMax(context.Background(), rows*cost-1)
	_, err = r.Read(ctx, agentRead, nil, action.Statement{})
	require.ErrorIs(t, err, budget.ErrSizeLimit)
}

// A read runs again once at most: lost twice, it returns the error.
func TestReadRetriesOnlyOnce(t *testing.T) {
	t.Parallel()
	f := newFakePG(func(_ int, sql string) fakeAction {
		if sql == agentRead {
			return fakeDrop
		}
		return fakeAnswer
	})
	r := NewReader(f.pool(t), action.DefaultLimits(), time.Now)

	_, err := r.Read(context.Background(), agentRead, nil, action.Statement{})
	require.Error(t, err)
	require.Equal(t, 2, f.count(agentRead))
}

// A read that lost its connection after a row arrived is not run again:
// part of its result came back.
func TestReadDoesNotRetryAfterARowArrived(t *testing.T) {
	t.Parallel()
	f := newFakePG(func(conn int, sql string) fakeAction {
		if conn == 1 && sql == agentRead {
			return fakeRowsDrop
		}
		return fakeAnswer
	})
	r := NewReader(f.pool(t), action.DefaultLimits(), time.Now)

	_, err := r.Read(context.Background(), agentRead, nil, action.Statement{})
	require.Error(t, err)
	require.Equal(t, 1, f.count(agentRead))
}

// A read whose caller's context ended is not run again.
func TestReadDoesNotRetryOnceItsContextEnded(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithCancel(context.Background())
	f := newFakePG(func(conn int, sql string) fakeAction {
		if conn == 1 && sql == agentRead {
			cancel()
			return fakeDrop
		}
		return fakeAnswer
	})
	r := NewReader(f.pool(t), action.DefaultLimits(), time.Now)

	_, err := r.Read(ctx, agentRead, nil, action.Statement{})
	require.Error(t, err)
	require.Equal(t, 1, f.count(agentRead))
}

// A write is never run again, even when its connection was lost before it
// returned anything: the database may have applied it.
func TestWriteIsNeverRetried(t *testing.T) {
	t.Parallel()
	const write = "insert into public.leads (n) values (1)"
	f := newFakePG(func(_ int, sql string) fakeAction {
		if sql == write {
			return fakeDrop
		}
		return fakeAnswer
	})
	s := NewStore(f.pool(t), action.DefaultLimits(), time.Now)
	in := action.Intent{RunID: uuid.Must(uuid.NewV7()), Text: "add a lead"}

	_, err := s.Write(context.Background(), in, action.OpInsert, write, nil, nil)
	require.Error(t, err)
	require.Equal(t, 1, f.count(write))
}

func TestConnectionLostIsOnlyALostConnection(t *testing.T) {
	t.Parallel()
	require.False(t, connectionLost(nil))
	require.False(t, connectionLost(context.Canceled))
	require.False(t, connectionLost(context.DeadlineExceeded))
	require.True(t, connectionLost(net.ErrClosed))
	require.True(t, connectionLost(fmt.Errorf("begin: %w", pgconn.ErrConnClosed)))
	require.False(t, connectionLost(&pgconn.PgError{Code: "08006"}), "the database answered")
	require.False(t, connectionLost(&pgconn.PgError{Code: "28P01"}))
	require.False(t, connectionLost(errors.New("refused")))
	// Through the database relay: the socket dying under a paused computer
	// is a lost connection; the relay's own close code is not.
	require.True(t, connectionLost(fmt.Errorf("failed to get reader: %w", io.EOF)))
	require.True(t, connectionLost(fmt.Errorf("failed to read frame header: %w", syscall.ECONNRESET)))
	const byteLimitClose = 4003
	require.False(t, connectionLost(fmt.Errorf("receive message failed: %w", &pgdial.RelayClosedError{Code: byteLimitClose})))
	// The relay closes every connection at its grant's exp: a read cut by
	// that close runs once more, on a connection with the renewed grant.
	const grantExpiredClose = 4100
	require.True(t, connectionLost(fmt.Errorf("receive message failed: %w", &pgdial.RelayClosedError{Code: grantExpiredClose})))
	require.False(t, connectionLost(&pgconn.ConnectError{Config: &pgconn.Config{}}), "a dial the relay refused is not run again")
	const byteLimitRelayClose = 4103
	require.False(t, connectionLost(fmt.Errorf("receive message failed: %w", &pgdial.RelayClosedError{Code: byteLimitRelayClose})))
}
