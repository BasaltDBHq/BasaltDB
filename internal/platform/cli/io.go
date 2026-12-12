package cli

import (
	"bufio"
	"cmp"
	"context"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/basaltdbhq/basaltdb/internal/config"
)

// Rows, Row and Result are the parts of a query's answer the CLI's
// connections give, written as unnamed interfaces: the same types as the
// setup service's, with no import of it and no driver type.
type (
	Rows = interface {
		Close()
		Err() error
		Next() bool
		Scan(dest ...any) error
	}
	Row    = interface{ Scan(dest ...any) error }
	Result = interface{ RowsAffected() int64 }
)

// Querier runs a statement or a query on a connection the shell opened. It
// is the setup service's query port (setup.Querier), declared here because
// an inbound adapter names no driver.
type Querier = interface {
	Exec(ctx context.Context, sql string, args ...any) (Result, error)
	Query(ctx context.Context, sql string, args ...any) (Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) Row
}

// Conn is a database connection the shell opened (Host.Connect): its
// queries and its close. The app's adapter behind it keeps the driver.
type Conn interface {
	Querier
	Close(ctx context.Context) error
}

// AgentConn is the agent's own connection init --remote reads with.
type AgentConn = Conn

// IO is everything a command touches outside its arguments, so tests
// can drive commands without a terminal.
type IO struct {
	Ctx    context.Context
	Stdin  *bufio.Reader
	Stdout io.Writer
	Stderr io.Writer
	Getenv func(string) string
	Now    func() time.Time
	// Rand is the randomness source (crypto/rand outside tests).
	Rand io.Reader
	// Terminal is the stdin file when it is a terminal, for hidden input.
	Terminal *os.File
	// Interactive is true when a person answers at a terminal: init asks
	// its setup questions only then.
	Interactive bool
	// Width is the terminal's width in columns, 0 when stdout is no
	// terminal; tests set it.
	Width func() int
	// SystemConfigPath replaces the system path of engine.json in tests
	// (empty: config.DefaultPath(goos)).
	SystemConfigPath string
	// Paths point commands at temporary files in tests.
	Paths PathOverrides
	// RolePrefix replaces guard.DefaultPrefix for basalt init --remote's
	// first code, before any credential names the role; tests set it, so
	// tests sharing a database server keep their roles apart.
	RolePrefix string
	// Goos is the platform whose paths and service manager init uses.
	Goos string
	// Host runs what init does outside Postgres (sudo, the service probe,
	// claude mcp add); tests use a fake.
	Host Machine
	// Shell is what the shell reaches outside itself: connections, the
	// trust profiles and the hardened config open.
	Shell Host
	// AgentLogin logs in with the agent's credential (basalt init
	// --remote): nil and no error when the database refuses the login.
	AgentLogin func(ctx context.Context, dsn string) (AgentConn, error)
	// Dial opens a database connection (Connect outside tests).
	Dial func(ctx context.Context, dsn string) (Conn, error)
	// Probe tries a login bound to fail, to confirm a credential's TLS
	// protection (hardenedCredential); probeLogin outside tests.
	Probe func(ctx context.Context, dsn string) error
	// FetchChain reads the chain a database presents with the TLS
	// handshake alone, before a pin is offered (FetchChain outside tests;
	// nil offers no pin).
	FetchChain func(ctx context.Context, host string, port int) ([]*x509.Certificate, error)
	// WebOnly reports whether this machine's network is web-only: it
	// reaches the web but not a database (basalt init --remote marks a
	// connect-only code with it). nil is false.
	WebOnly func(ctx context.Context) bool
	// CheckAccess asks the engine at the agent's socket to check the
	// access's role on its own database path (basalt init --remote;
	// shim.CheckAccess outside tests). Its errors wrap ErrEngineNotRunning
	// or ErrNoAccessCheck, or are the engine's tool error. nil asks no
	// engine.
	CheckAccess func(ctx context.Context, socket, setupID string) (AccessCheck, error)
	// StartEngine starts the engine of the config at configPath as basalt
	// mcp does, and returns once the agent's socket answers; ErrNoStart when
	// this run may not start it (a service config, root but on a recognized
	// bot computer, a config another user owns). nil starts none.
	StartEngine func(ctx context.Context, configPath, socket string, cfg *config.Config) error
}

// AccessCheck is the engine's answer to basalt init --remote's check of the
// access's role (CONTRACT.md, Setup, basalt init --remote).
type AccessCheck struct {
	Login         string
	GuardVersion  int
	SetupRecorded bool
}

// ErrEngineNotRunning: no engine answered on the agent's socket, so nothing
// was checked.
var ErrEngineNotRunning = errors.New("no engine answers on the database access's socket")

// ErrNoAccessCheck: an engine answered but did not check the access (it is
// older, restarting, has no database for the agent yet, or the socket is
// another OS user's), so nothing was checked.
var ErrNoAccessCheck = errors.New("the engine did not check the access")

// ErrNoStart: this run may not start the engine (a service config, root
// but on a recognized bot computer, or a config another user owns).
var ErrNoStart = errors.New("basalt does not start this engine itself")

// Fail prints err and returns its exit code. An error can carry database
// text (a Postgres detail quotes the values an agent wrote), so it is
// escaped (TerminalText) and its later lines are indented: no line of
// it can pass for a line basalt printed.
func (c *IO) Fail(err error) int {
	if errors.Is(err, flag.ErrHelp) {
		return ExitOK // the flag set already printed its usage
	}
	msg := strings.ReplaceAll(TerminalText(err.Error()), "\n", "\n"+failIndent)
	fmt.Fprintf(c.Stderr, "basalt: %s\n", msg)
	if errors.Is(err, ErrUsage) {
		return ExitUsage
	}
	return ExitError
}

// failIndent starts each later line of an error printed by Fail.
const failIndent = "  "

// Flags is the named flag set, printing to Stderr.
func (c *IO) Flags(name string) *flag.FlagSet {
	fs := NewFlagSet(name)
	fs.SetOutput(c.Stderr)
	return fs
}

// SystemConfig is the system path of engine.json; tests point it at a
// temporary file.
func (c *IO) SystemConfig() string {
	return cmp.Or(c.SystemConfigPath, config.DefaultPath(c.Goos))
}

// PathOverrides point a command at temporary files in tests: the engine
// config, and for init the socket directory and the credential file. The
// zero value finds everything by itself.
type PathOverrides struct{ Config, SocketDir, CredFile string }

// FindConfig is the engine.json this command uses ([Config discovery]).
// With an agent named, and two configs, it is the one that holds the agent.
func (c *IO) FindConfig(agent string) (string, error) {
	if c.Paths.Config != "" {
		return c.Paths.Config, nil
	}
	return DiscoverConfigFor(c.Host, c.SystemConfig(), agent, func(path string) (bool, bool) {
		cfg, err := LoadEngineConfig(c, path)
		if err == nil {
			return HoldsAgent(cfg, agent), true
		}
		// A service engine's config this person cannot read: its socket
		// says which agents it serves.
		return path == c.SystemConfig() && c.serves(agent), false
	})
}

// serves reports whether a service engine's socket directory has the
// agent's socket.
func (c *IO) serves(agent string) bool {
	if !config.ValidAgentName(agent) {
		return false
	}
	fi, err := os.Stat(config.SocketPath(cmp.Or(c.Paths.SocketDir, config.DefaultSocketDir(c.Goos)), agent))
	return err == nil && fi.Mode()&os.ModeSocket != 0
}

// RefuseSecondConfig is the error of a setup that would write the person's
// own engine.json while the system one exists: a second config would make
// every later command stop on two. Root and the tests' path overrides write
// where they are told.
func (c *IO) RefuseSecondConfig() error {
	if c.Host.Euid() == 0 || c.Paths.Config != "" {
		return nil
	}
	system := c.SystemConfig()
	_, err := os.Stat(system)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil
	case errors.Is(err, fs.ErrPermission):
		return fmt.Errorf("cannot tell whether the engine config %s exists: this user may not read its directory (%w). Check with sudo ls %s; if it holds no engine.json, remove the directory with sudo and run basalt init again", system, err, filepath.Dir(system))
	case err != nil:
		return fmt.Errorf("cannot tell whether the engine config %s exists: %w", system, err)
	}
	return fmt.Errorf("the engine config %s exists already: run basalt init as its owner (with sudo), not as this user", system)
}

// WithIO adapts a guard command to the command table: open builds the
// command's IO.
func WithIO(open func(context.Context, Stdio, func(string) string) *IO,
	f func(c *IO, args []string) int,
) func(context.Context, []string, Stdio) int {
	return func(ctx context.Context, args []string, std Stdio) int {
		return f(open(ctx, std, os.Getenv), args)
	}
}
