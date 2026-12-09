//go:build linux

package botuser

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// These run as root only in a throwaway Linux container without systemd
// (make test-root-container), the computer this package is for: they make
// real OS users.
const rootTestEnv = "BASALT_TEST_PLUGIN_ISOLATION"

const (
	childEnv  = "BOTUSER_TEST_CHILD"
	reportEnv = "BOTUSER_TEST_REPORT"
	testUser  = "basaltbot"
)

func needRoot(t *testing.T) {
	t.Helper()
	if os.Getenv(rootTestEnv) != "1" || os.Geteuid() != 0 {
		t.Skipf("needs root in a throwaway container (%s=1)", rootTestEnv)
	}
}

// TestBotUserAsRoot: root makes the user, copies the binary, drops for good
// and runs the copy as the user, with the user's environment; a second run
// reuses the user; a user without a home of its own is refused.
func TestBotUserAsRoot(t *testing.T) {
	needRoot(t)
	run := func() string {
		cmd := exec.Command(os.Args[0], "-test.run=^TestBotUserChild$", "-test.v", "-test.count=1")
		cmd.Env = append(os.Environ(), childEnv+"=1", "SUDO_UID=1000", "SUDO_USER=someone", "XDG_RUNTIME_DIR=/run/user/0")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("child: %v\n%s", err, out)
		}
		return string(out)
	}
	out := run()
	a, ok, err := Lookup(testUser)
	if err != nil || !ok {
		t.Fatalf("Lookup = %v, %v", ok, err)
	}
	for _, want := range []string{
		fmt.Sprintf("ids %d %d %d %d %d %d groups [%d]", a.UID, a.UID, a.UID, a.GID, a.GID, a.GID, a.GID),
		"setuid0 refused",
		"home /home/" + testUser + " cwd /home/" + testUser,
		"config /home/" + testUser + "/.config sudo  runtime ",
		"exe /home/" + testUser + "/bin/basalt",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("report lacks %q:\n%s", want, out)
		}
	}
	if !HasConfig(a) {
		t.Fatalf("HasConfig is false after the user wrote %s", a.ConfigPath())
	}
	fi, err := os.Stat(a.Binary())
	if err != nil || !ownedBy(fi, a.UID) || fi.Mode().Perm() != binaryMode {
		t.Fatalf("copy %s: %v %v", a.Binary(), fi, err)
	}
	// Again: the same user, nothing made twice.
	run()
	if b, _, _ := Lookup(testUser); b != a {
		t.Fatalf("second run's user %+v, first %+v", b, a)
	}

	if out, err := exec.Command("useradd", "--system", "--user-group", "--no-create-home", "--home-dir", "/nonexistent", "--shell", "/usr/sbin/nologin", "basaltnohome").CombinedOutput(); err != nil {
		t.Fatalf("useradd: %v %s", err, out)
	}
	if _, err := Ensure(context.Background(), "basaltnohome"); err == nil || !strings.Contains(err.Error(), "userdel basaltnohome") {
		t.Fatalf("Ensure of a homeless user = %v", err)
	}
}

// TestBotUserChild is the root process TestBotUserAsRoot starts.
func TestBotUserChild(t *testing.T) {
	if os.Getenv(childEnv) != "1" {
		t.Skip("run by TestBotUserAsRoot")
	}
	a, err := Ensure(context.Background(), testUser)
	if err != nil {
		t.Fatal(err)
	}
	os.Setenv(childEnv, "")
	os.Setenv(reportEnv, "1")
	t.Fatal(Become(a, []string{"-test.run=^TestBotUserReport$", "-test.v", "-test.count=1"}, true))
}

// TestBotUserReport runs as the user, from the copy, after the exec.
func TestBotUserReport(t *testing.T) {
	if os.Getenv(reportEnv) != "1" {
		t.Skip("run by TestBotUserChild")
	}
	r, e, s := unix.Getresuid()
	rg, eg, sg := unix.Getresgid()
	groups, _ := syscall.Getgroups()
	fmt.Printf("ids %d %d %d %d %d %d groups %v\n", r, e, s, rg, eg, sg, groups)
	if syscall.Setuid(0) == nil {
		fmt.Println("setuid0 worked")
	} else {
		fmt.Println("setuid0 refused")
	}
	cwd, _ := os.Getwd()
	fmt.Printf("home %s cwd %s\n", os.Getenv("HOME"), cwd)
	fmt.Printf("config %s sudo %s runtime %s\n", os.Getenv("XDG_CONFIG_HOME"), os.Getenv("SUDO_UID"), os.Getenv("XDG_RUNTIME_DIR"))
	exe, _ := os.Executable()
	fmt.Printf("exe %s\n", exe)
	a := Account{Home: os.Getenv("HOME")}
	if err := os.MkdirAll(a.ConfigHome()+"/basalt", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.ConfigPath(), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
}
