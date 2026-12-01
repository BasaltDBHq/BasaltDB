package setupcli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os/user"
	"path/filepath"
	"strings"
	"time"

	"github.com/basaltdbhq/basaltdb/internal/config"
	"github.com/basaltdbhq/basaltdb/internal/core/guardmodel"
	"github.com/basaltdbhq/basaltdb/internal/core/links"
	"github.com/basaltdbhq/basaltdb/internal/core/servicespec"
	"github.com/basaltdbhq/basaltdb/internal/core/setupcode"
	"github.com/basaltdbhq/basaltdb/internal/engine"
	"github.com/basaltdbhq/basaltdb/internal/engine/in/enginecli"
	"github.com/basaltdbhq/basaltdb/internal/lib/buildinfo"
	"github.com/basaltdbhq/basaltdb/internal/platform/cli"
	"github.com/basaltdbhq/basaltdb/internal/setup"
	"github.com/basaltdbhq/basaltdb/internal/setup/in/localsetup"
)

// RunLocal is basalt init on a person-operated engine (CONTRACT.md,
// basalt init, persona 1). It only starts things: it installs the engine
// service through the system's administrator dialog when there is none
// yet, waits for the engine's setup page, then prints the setup link and
// opens it in the browser. The person does the rest on the page. It asks
// nothing in the terminal and never reads the admin connection string.
// The service's fixed scripts and paths come from h.
func RunLocal(c *cli.IO, h LocalHost, args []string) int {
	job, remove, err := parseInitLocal(c, args)
	if errors.Is(err, flag.ErrHelp) {
		return cli.ExitOK
	}
	if err != nil {
		return c.Fail(err)
	}
	if c.Host.Euid() == 0 {
		return c.Fail(fmt.Errorf("%w: run basalt init as your own OS user, not root: the agent runs as that user, and basalt init asks for your password in the system's dialog when it needs one", cli.ErrUsage))
	}
	me, err := user.Current()
	if err != nil {
		return c.Fail(fmt.Errorf("your OS user cannot be read: %w", err))
	}
	job.OSUser = me.Username
	installed := c.Host.System(io.Discard, io.Discard).Exists(h.OSUnitPath(c.Goos))
	if remove && !installed {
		// Nothing to remove, and a removal never installs anything.
		fmt.Fprintln(c.Stderr, nothingToRemoveLine)
		return cli.ExitOK
	}
	if err := enginecli.EnsureService(c, h); err != nil {
		return c.Fail(err)
	}
	if installed {
		if err := restartOlderEngine(c, h); err != nil {
			return c.Fail(err)
		}
	}
	// A config in the person's own folder from before the last breaking
	// release (0.0.1 kept its config there) would be a second config next
	// to the one the page writes: it goes aside once the service is in
	// place. The dialog's script did the same for the system path.
	if err := moveBreakingUserConfig(c); err != nil {
		return c.Fail(err)
	}
	state, err := waitForSetupPage(c)
	if err != nil {
		return c.Fail(err)
	}
	if remove {
		return removeLink(c, h, job, state)
	}
	switch state {
	case setup.EngineSetUp:
		if code, reset := changeLink(c, h, job); !reset {
			return code
		}
		// The person answered "No, this isn't mine" and reset the engine
		// through the administrator dialog (Not your database): once it
		// waits for a first install, this init goes on to the install link.
		next, err := waitForSetupPage(c)
		if err != nil {
			return c.Fail(err)
		}
		if next != setup.EngineWaiting {
			return c.Fail(errors.New("the engine was set up again before this init could open the install page; run basalt init again"))
		}
	case setup.EngineRemoved:
		// The page removed BasaltDB and this engine still runs, serving no
		// agent (its removal job did not run): it sets up again as a first
		// install, --demo or not.
		fmt.Fprintln(c.Stderr, removedAgainLine)
	case setup.EngineWaiting, setup.EngineResetAsked, setup.EngineUpdated, setup.EngineAgentRemoved, setup.EngineChanged:
		// EngineResetAsked is never the answer here: waitForSetupPage
		// takes a "No" it finds at the start as an engine set up.
		// EngineUpdated is only waitForRemoval's.
	}
	link, err := localsetup.Link(links.DefaultLocal, job)
	if err != nil {
		return c.Fail(err)
	}
	fmt.Fprintln(c.Stdout, link)
	fmt.Fprintln(c.Stdout, "basalt mcp --agent "+job.Agent)
	if err := c.Host.OpenURL(c.Ctx, link); err != nil {
		fmt.Fprintln(c.Stderr, "basalt: the browser did not open; open the link above by hand")
	}
	fmt.Fprintln(c.Stderr, "basalt: finish the setup on the page that opened: the person types their database's admin connection string there, never here. Agent: register the last line above as an MCP server in your client now, then show the person the link.")
	return cli.ExitOK
}

// moveBreakingUserConfig moves the folder of an engine.json in the person's
// own config folder from before the last breaking release aside
// (moveBreakingConfigAside) and says so in one line.
func moveBreakingUserConfig(c *cli.IO) error {
	base, err := c.Host.UserConfigDir()
	if err != nil {
		return nil //nolint:nilerr // no config folder of the person's: nothing to move
	}
	return moveBreakingConfig(c, config.UserPath(base))
}

// moveBreakingConfig is moveBreakingConfigAside on path, with its
// line.
func moveBreakingConfig(c *cli.IO, path string) error {
	old, err := moveBreakingConfigAside(path)
	if err != nil || old == "" {
		return err
	}
	fmt.Fprintln(c.Stderr, breakingMovedLine(path, old))
	return nil
}

// restartOlderEngine restarts the engine service when it runs a different
// build than this basalt: an upgraded basalt (brew upgrade, a new release)
// is not the running engine until the service's own copy is replaced and
// the service restarts. The restart is the administrator dialog's fixed
// script, which copies this basalt over the service's copy first unless
// this basalt is that copy; with no dialog init stops and says how. An
// engine that does not answer is left to waitForSetupPage. No message here
// names a command to run as root: the agent has no terminal to type a
// password in, so the next step is always basalt init again.
func restartOlderEngine(c *cli.IO, h LocalHost) error {
	build, err := c.Host.EngineBuild(c.Ctx, links.DefaultLocal)
	if err != nil {
		// Nothing answers: the engine is starting or down, and the wait
		// for its page says which.
		return nil //nolint:nilerr // an engine that does not answer is not a different build
	}
	if build == buildinfo.Version {
		return nil
	}
	newer, err := newerThanEngine(build)
	if err != nil || !newer {
		return err
	}
	bin, err := c.Host.ResolvedExecutable()
	if err != nil {
		return fmt.Errorf("the engine service runs a different build of basalt than this one, and this basalt's links do not resolve, so it cannot be copied to the service: %w", err)
	}
	script, err := h.OSRestartScript(c.Goos, bin)
	if err != nil {
		return err
	}
	service := h.OSServiceBinary(c.Goos)
	what := "restart it"
	if bin != service {
		what = fmt.Sprintf("copy %s to %s, root's, and restart it", bin, service)
	}
	if err := c.Host.DialogAvailable(c.Goos); err != nil {
		return fmt.Errorf("the engine service runs a different build of basalt than this one, and updating it needs the system's administrator dialog, which cannot be shown here (%w). Run basalt init again in a desktop session on this machine", err)
	}
	fmt.Fprintf(c.Stderr, "basalt: the engine service runs a different build than this basalt. Asking for your password in the system's administrator dialog to %s.\n", what)
	if err := c.Host.AdminDialog(c.Ctx, c.Goos, servicespec.RestartPrompt, script, c.Stderr); err != nil {
		if errors.Is(err, servicespec.ErrDialogCancelled) {
			return errors.New("the administrator dialog was closed, so the engine service was not updated and still runs a different build. Run basalt init again and answer the dialog")
		}
		return fmt.Errorf("the engine service was not updated: %w. Run basalt init again", err)
	}
	// The engine is down while it restarts: wait for /healthz to answer
	// before the build is read again, or a not-yet-answering engine would
	// count as a restart that worked.
	again, err := waitForEngineBuild(c)
	if err != nil {
		return fmt.Errorf("the engine service did not answer on %s within %s after the restart (%w). See %s for why, then run basalt init again", links.DefaultLocal, restartAnswerWait, err, engine.LogHint(c.Goos))
	}
	if again != buildinfo.Version {
		return fmt.Errorf("the engine service was restarted but still runs a different build of basalt than this one: its unit file (%s) starts another binary than %s, the copy basalt init makes, as an install from before that copy did. Ask the person: removing BasaltDB on the setup page (which deletes the ledger for good) and then running basalt init again installs the service onto this basalt", h.OSUnitPath(c.Goos), service)
	}
	fmt.Fprintln(c.Stderr, "basalt: the engine service is restarted onto this build.")
	return nil
}

// newerThanEngine reports whether this basalt is a newer build than the
// engine's, the only case init copies it to the service: it never moves the
// service to an older build. An engine that sends no build is older than
// the rule that added it. The same version spelled apart is no change; an
// older this basalt, or one whose order cannot be told, is an error that
// names both builds and says to update this basalt first.
func newerThanEngine(build string) (bool, error) {
	if build == "" {
		return true, nil
	}
	this, okThis := buildinfo.ParseVersion(buildinfo.Version)
	engine, okEngine := buildinfo.ParseVersion(build)
	c, ok := buildinfo.CompareVersions(this, engine), okThis && okEngine
	switch {
	case ok && c > 0:
		return true, nil
	case ok && c == 0:
		return false, nil
	case ok:
		return false, fmt.Errorf("the engine service runs basalt %s, newer than this basalt (%s), and basalt init never moves it to an older build. Update this basalt to %s or later first (brew upgrade basaltdbhq/tap/basaltdb, or the release page), then run basalt init again", build, buildinfo.Version, build)
	}
	return false, fmt.Errorf("the engine service runs basalt %s and this basalt is %s, and which is newer cannot be told, so basalt init leaves the service as it is. Run basalt init again from a released basalt build", build, buildinfo.Version)
}

// restartAnswerWait bounds how long init waits for the engine to answer
// /healthz after the restart.
const restartAnswerWait = 15 * time.Second

// waitForEngineBuild polls the engine's /healthz until it answers, and
// returns the build it reports.
func waitForEngineBuild(c *cli.IO) (string, error) {
	ctx, cancel := context.WithTimeout(c.Ctx, restartAnswerWait)
	defer cancel()
	for {
		build, err := c.Host.EngineBuild(ctx, links.DefaultLocal)
		if err == nil {
			return build, nil
		}
		select {
		case <-ctx.Done():
			return "", err
		case <-time.After(setup.SetupWaitStep):
		}
	}
}

// changeLink is basalt init on an engine that is already set up: it prints
// and opens the setup page's CHANGE link for the agent, where the person
// picks Update or Remove (CONTRACT.md, The local setup page). It prints no
// basalt mcp line: the agent is registered already. reset: the person
// answered "No, this isn't mine" on the page and reset the engine through
// the administrator dialog (Not your database), and init goes on to the
// install. The page's Update for the agent ends the wait at once: the
// agent goes on.
// With job.Job JobRemove (basalt init --remove) it opens the removal's own
// link instead, the same wait after it.
func changeLink(c *cli.IO, h LocalHost, job localsetup.Job) (code int, reset bool) {
	demoAsked := job.Demo
	if job.Job != setup.JobRemove {
		job.Job = setup.JobChange
	}
	job.Demo = false
	link, err := localsetup.Link(links.DefaultLocal, job)
	if err != nil {
		return c.Fail(err), false
	}
	// Taken before the link is out: an Update that finished before it, for
	// an earlier init, does not end this one.
	opened := c.Now()
	fmt.Fprintln(c.Stdout, link)
	if err := c.Host.OpenURL(c.Ctx, link); err != nil {
		fmt.Fprintln(c.Stderr, "basalt: the browser did not open; open the link above by hand")
	}
	if job.Job == setup.JobRemove {
		fmt.Fprintln(c.Stderr, "basalt: on the page that opened, paste your database's admin connection string and press Remove: it removes BasaltDB from the database and this computer. Type the string there, never here.")
	} else {
		fmt.Fprintln(c.Stderr, "basalt: the engine on this computer is already set up. The page that opened checks it: fix what it shows, or update or remove BasaltDB. Type your database's admin connection string there when it asks, never here.")
	}
	if demoAsked {
		fmt.Fprintln(c.Stderr, "basalt: --demo starts a fresh demo, and BasaltDB is already set up on this computer. To start over with the demo: on the page that opened, choose Update or remove BasaltDB, then Remove, then run basalt init --demo again.")
	}
	state, changed := waitForRemoval(c, job.Agent, opened)
	switch state {
	case setup.EngineChanged:
		fmt.Fprintf(c.Stderr, "basalt: the setup page finished a change for the database access %s: %s. The agent can go on; it needs no restart.\n", job.Agent, changeText(changed))
		return cli.ExitOK, false
	case setup.EngineRemoved:
		fmt.Fprintln(c.Stderr, removedLine)
		return cli.ExitOK, false
	case setup.EngineAgentRemoved:
		fmt.Fprintf(c.Stderr, "basalt: BasaltDB is removed from the database of the database access %s. The engine stays on this computer for its other database accesses.\n", job.Agent)
		return cli.ExitOK, false
	case setup.EngineResetAsked:
		if code := resetEngineService(c, h); code != cli.ExitOK {
			return code, false
		}
		return cli.ExitOK, true
	case setup.EngineUpdated:
		fmt.Fprintf(c.Stderr, "basalt: the guard is updated on the setup page. The database access %s can go on; it needs no restart.\n", job.Agent)
		return cli.ExitOK, false
	case setup.EngineWaiting, setup.EngineSetUp:
	}
	fmt.Fprintln(c.Stderr, "basalt: this init stops waiting. Run status to see what the page changed; show the person the link above again only if they ask.")
	return cli.ExitOK, false
}

// removeLink is basalt init --remove once the engine answered. An engine
// that serves the agent opens the removal's own link. An engine that serves
// no agent (the page removed it and its removal job did not finish, or it
// never had an agent) is removed by the fixed removal script through the
// administrator dialog: one password, and nothing left.
// changeText is what a fix the page finished did, for the line that ends
// the wait.
func changeText(job string) string {
	switch job {
	case setup.JobTrust:
		return "the database's certificate is checked"
	case setup.JobLabels:
		return "columns are labeled"
	case setup.JobPasskeyAdd:
		return "a passkey is added"
	case setup.JobPasskeyRemove:
		return "a passkey is removed"
	case setup.JobRepair:
		return "the access's login is fixed"
	}
	return "its setup is changed"
}

func removeLink(c *cli.IO, h LocalHost, job localsetup.Job, state setup.BasaltEngineState) int {
	job.Job = setup.JobRemove
	if state == setup.EngineSetUp {
		code, _ := changeLink(c, h, job)
		return code
	}
	return runServiceDialog(c, serviceDialog{
		script:    h.OSRemoveScript,
		prompt:    servicespec.RemovePrompt,
		noDialog:  "the engine service is removed through the system's administrator dialog, which cannot be shown here (%w). Run basalt init --remove again in a desktop session on this machine",
		asking:    "basalt: this computer's engine serves no database access. Asking for your password in the system's administrator dialog to remove it: it stops the service and deletes its files.",
		cancelled: "the administrator dialog was closed, so the engine service stays. Run basalt init --remove again to remove it",
		failed:    "the engine service was not removed: %w",
		done:      "basalt: the engine service is removed from this computer.",
	})
}

// The lines basalt init prints after the setup page removed BasaltDB
// (CONTRACT.md, The local setup page, Removing the engine service).
const (
	removedLine      = "basalt: BasaltDB is removed from your database, and the engine is removing itself from this computer. The page shows when it is done; nothing more is needed here."
	removedAgainLine = "basalt: BasaltDB was removed from your database earlier. Setting up again on this computer's engine."
	// nothingToRemoveLine: basalt init --remove where no engine serves an
	// agent.
	nothingToRemoveLine = "basalt: BasaltDB is not set up on this computer, so there is nothing to remove."
)

// waitForRemoval asks the engine, for up to setup.RemovalWait (as long as an
// approval wait), whether the page's Remove deleted engine.json
// (ENGINE_REMOVED, or no engine answers and its config folder is gone: the
// removal job removed it, EngineRemoved), the person answered "No, this
// isn't mine" (RESET_ASKED, EngineResetAsked), the page's Update for
// agent finished after opened, when init opened the link (GUARD_UPDATED,
// EngineUpdated), or a fix finished for agent after opened (CHANGED_<job>,
// EngineChanged, with the job). A fix before opened never ends it. Any other
// answer keeps waiting until the time is up (EngineSetUp).
func waitForRemoval(c *cli.IO, agent string, opened time.Time) (setup.BasaltEngineState, string) {
	ctx, cancel := context.WithTimeout(c.Ctx, setup.RemovalWait)
	defer cancel()
	for {
		code, err := c.Host.SetupState(ctx, links.DefaultLocal, agent, opened)
		switch {
		case err == nil && code == setup.CodeEngineRemoved:
			return setup.EngineRemoved, ""
		case err == nil && code == setup.CodeResetAsked:
			return setup.EngineResetAsked, ""
		case err == nil && code == setup.CodeGuardUpdated:
			return setup.EngineUpdated, ""
		case err == nil && code == setup.CodeAgentRemoved:
			return setup.EngineAgentRemoved, ""
		case err == nil && strings.HasPrefix(code, setup.CodeChangedPrefix):
			return setup.EngineChanged, strings.TrimPrefix(code, setup.CodeChangedPrefix)
		case err != nil && !c.Host.System(io.Discard, io.Discard).Exists(filepath.Dir(config.DefaultPath(c.Goos))):
			return setup.EngineRemoved, ""
		}
		select {
		case <-ctx.Done():
			return setup.EngineSetUp, ""
		case <-time.After(setup.RemovalWaitStep):
		}
	}
}

// resetEngineService resets BasaltDB on this computer after the person
// answered "No, this isn't mine" on the setup page, through the
// administrator dialog with its fixed script (service.ResetScript): it
// deletes the engine's config, credentials and pins and restarts the
// service. The person's password is the proof the page cannot give.
func resetEngineService(c *cli.IO, h LocalHost) int {
	return runServiceDialog(c, serviceDialog{
		script:    h.OSResetScript,
		prompt:    servicespec.ResetPrompt,
		noDialog:  "BasaltDB on this computer is reset through the system's administrator dialog, which cannot be shown here (%w), so nothing was reset. Run basalt init again in a desktop session on this machine",
		asking:    "basalt: you answered that the database this computer's BasaltDB serves is not yours. Asking for your password in the system's administrator dialog to reset BasaltDB on this computer: it deletes the engine's config, its agents' credentials and its certificate pins, and restarts the engine. No database is touched.",
		cancelled: "the administrator dialog was closed, so nothing was reset. Run basalt init again and answer the question on the page again",
		failed:    "BasaltDB on this computer was not reset: %w",
		done:      "basalt: BasaltDB on this computer is reset; nothing changed in any database. Opening the setup page for your own database.",
	})
}

// LocalHost is what basalt init on a person-operated engine reaches
// outside the CLI: the engine service's fixed scripts, its unit's path and
// its default OS user.
type LocalHost interface {
	enginecli.InstallHost
	// OSRemoveScript is the fixed script that removes the engine service,
	// for a removal its removal job cannot finish (basalt init --remove).
	OSRemoveScript(goos string) (string, error)
	// OSRestartScript is the fixed script that restarts the engine service
	// onto binary, copying it to OSServiceBinary first unless it is that
	// copy.
	OSRestartScript(goos, binary string) (string, error)
	// OSResetScript is the fixed script that resets BasaltDB on this
	// computer.
	OSResetScript(goos string) (string, error)
}

// serviceDialog is one fixed script run through the administrator dialog,
// with what init says around it.
type serviceDialog struct {
	script                                            func(goos string) (string, error)
	prompt, noDialog, asking, cancelled, failed, done string
}

func runServiceDialog(c *cli.IO, d serviceDialog) int {
	if err := c.Host.DialogAvailable(c.Goos); err != nil {
		return c.Fail(fmt.Errorf(d.noDialog, err))
	}
	script, err := d.script(c.Goos)
	if err != nil {
		return c.Fail(err)
	}
	fmt.Fprintln(c.Stderr, d.asking)
	if err := c.Host.AdminDialog(c.Ctx, c.Goos, d.prompt, script, c.Stderr); err != nil {
		if errors.Is(err, servicespec.ErrDialogCancelled) {
			return c.Fail(errors.New(d.cancelled))
		}
		return c.Fail(fmt.Errorf(d.failed, err))
	}
	fmt.Fprintln(c.Stderr, d.done)
	return cli.ExitOK
}

// parseInitLocal reads basalt init's flags on a person-operated engine:
// --agent and --demo only. Any other flag is a usage error.
func parseInitLocal(c *cli.IO, args []string) (job localsetup.Job, remove bool, err error) {
	fs := cli.NewFlagSet("init")
	fs.SetOutput(c.Stderr)
	agent := fs.String("agent", "", "the database access's name (default: "+setupcode.DemoAgent+")")
	demoFlag := fs.Bool("demo", false, "set up the sample database instead of your own tables")
	removeFlag := fs.Bool("remove", false, "the person asked to remove BasaltDB: open the removal's page")
	fs.Usage = func() {
		fmt.Fprintln(c.Stderr, "usage: basalt init [--agent NAME] [--remote] [--demo | --remove]\n\n"+
			"Installs the engine service when needed, then prints and opens the setup link. Finish the setup on that page:\n"+
			"the admin connection string is typed there, never here.\n\n"+
			"  --agent NAME  the database access's name\n  --remote      on a bot's machine: make a setup code for the connect page\n  --demo        set up the sample database instead of your own tables\n"+
			"  --remove      the person asked to remove BasaltDB: open the page that removes it from the database and this computer\n\n"+cli.ManyAgentsHelp)
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return localsetup.Job{}, false, err
		}
		return localsetup.Job{}, false, fmt.Errorf("%w: basalt init on this computer takes only --agent, --demo and --remove; the setup page asks for the rest", cli.ErrUsage)
	}
	if fs.NArg() > 0 {
		return localsetup.Job{}, false, fmt.Errorf("%w: basalt init takes no arguments", cli.ErrUsage)
	}
	if *removeFlag && *demoFlag {
		return localsetup.Job{}, false, fmt.Errorf("%w: --remove and --demo do not go together", cli.ErrUsage)
	}
	name := *agent
	if name == "" {
		name = setupcode.DemoAgent
	}
	if !guardmodel.ValidAgentName(name) {
		return localsetup.Job{}, false, fmt.Errorf("%w: --agent %q is not a name a database access can have (lowercase letters, digits and _)", cli.ErrUsage, name)
	}
	return localsetup.Job{Job: setup.JobInstall, Agent: name, Demo: *demoFlag}, *removeFlag, nil
}

// waitForSetupPage waits until the engine answers its setup routes, and
// reads from the answer whether it is waiting for its config. An engine
// service the service manager started again during the wait, after an exit
// with an error, ends the wait at once, naming its log.
func waitForSetupPage(c *cli.IO) (setup.BasaltEngineState, error) {
	ctx, cancel := context.WithTimeout(c.Ctx, setup.SetupWait)
	defer cancel()
	firstRuns := -1
	for {
		// The empty probe: it names no agent, so it is never GUARD_UPDATED.
		code, err := c.Host.SetupState(ctx, links.DefaultLocal, "", time.Time{})
		switch {
		case err == nil && code == setup.CodeJobUnavailable:
			return setup.EngineSetUp, nil
		case err == nil && code == setup.CodeEngineRemoved:
			return setup.EngineRemoved, nil
		case err == nil && code == setup.CodeResetAsked:
			// A "No" left from an earlier page: the engine is set up, and
			// only the init that opened the page resets it.
			return setup.EngineSetUp, nil
		case err == nil:
			return setup.EngineWaiting, nil
		}
		if runs, last, err := c.Host.ServiceRuns(ctx, c.Goos); err == nil {
			// The counters are the service's whole life: only a start during
			// this wait counts.
			if firstRuns < 0 {
				firstRuns = runs
			}
			if runs > firstRuns && engine.CrashLoops(runs, last) {
				return 0, fmt.Errorf("the engine service keeps stopping: it started %d times and last exited with code %d. See %s for why", runs, last, engine.LogHint(c.Goos))
			}
		}
		select {
		case <-ctx.Done():
			return 0, fmt.Errorf("the engine service did not answer on %s within %s; see %s", links.DefaultLocal, setup.SetupWait, engine.LogHint(c.Goos))
		case <-time.After(setup.SetupWaitStep):
		}
	}
}
