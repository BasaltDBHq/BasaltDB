//go:build linux

package botuser

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/unix"
)

// These run as root only in a throwaway Linux container (make
// test-root-container): they make real OS users and folders at fixed
// paths. Nothing here depends on whether a service manager runs.
const rootTestEnv = "BASALT_TEST_PLUGIN_ISOLATION"

const (
	childEnv  = "BOTUSER_TEST_CHILD"
	createEnv = "BOTUSER_TEST_CREATE"
	reportEnv = "BOTUSER_TEST_REPORT"
	testUser  = "basaltbot"
	// keptDir is the one folder a bot's host keeps, set up the way such a
	// host sets it up: root:nogroup 2770, closed to others.
	keptDir = "/srv/botkept"
	marker  = "kept.txt"
)

func needRoot(t *testing.T) {
	t.Helper()
	if os.Getenv(rootTestEnv) != "1" || os.Geteuid() != 0 {
		t.Skipf("needs root in a throwaway container (%s=1)", rootTestEnv)
	}
}

func mustRun(t *testing.T, name string, args ...string) {
	t.Helper()
	if out, err := exec.Command(name, args...).CombinedOutput(); err != nil {
		t.Fatalf("%s %v: %v %s", name, args, err, out)
	}
}

// TestBotUserAsRoot: the bot installs basalt in a 2770 root:nogroup kept
// folder. Root makes the user and the engine folder beside the bin folder,
// adds only o+x to the kept folder, drops for good and runs the same
// root-owned binary as the user. Then the user, its group and its passwd
// entry are deleted (a replaced computer keeps the folder only), and the
// next start makes the user again with the folder's uid, which still reads
// its files. A missing folder without create, and a folder whose uid is
// another user's, are refused.
func TestBotUserAsRoot(t *testing.T) {
	needRoot(t)
	_ = exec.Command("userdel", testUser).Run()
	_ = exec.Command("groupdel", testUser).Run()
	if err := os.RemoveAll(keptDir); err != nil {
		t.Fatal(err)
	}
	nogroup, err := user.LookupGroup("nogroup")
	if err != nil {
		t.Fatalf("group nogroup: %v", err)
	}
	if err := os.MkdirAll(keptDir, 0o700); err != nil {
		t.Fatal(err)
	}
	mustRun(t, "chown", "root:nogroup", keptDir)
	mustRun(t, "chmod", "2770", keptDir)
	bin := filepath.Join(keptDir, "app", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(bin, "basalt")
	mustRun(t, "cp", os.Args[0], exe)
	mustRun(t, "chmod", "0755", exe)
	engineDir := EngineDir(exe)

	start := func(create bool) string {
		t.Helper()
		cmd := exec.Command(exe, "-test.run=^TestBotUserChild$", "-test.v", "-test.count=1")
		cmd.Env = append(os.Environ(), childEnv+"=1", createEnv+"="+strconv.FormatBool(create),
			"SUDO_UID=1000", "SUDO_USER=someone", "XDG_RUNTIME_DIR=/run/user/0")
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("child: %v\n%s", err, out)
		}
		return string(out)
	}

	out := start(true)
	a, ok, err := Lookup(testUser)
	if err != nil || !ok {
		t.Fatalf("Lookup = %v, %v", ok, err)
	}
	for _, want := range []string{
		fmt.Sprintf("ids %d %d %d %d %d %d groups [%d]", a.UID, a.UID, a.UID, a.GID, a.GID, a.GID, a.GID),
		"setuid0 refused",
		"home " + engineDir + " cwd " + engineDir,
		"config " + engineDir + "/.config sudo  runtime ",
		"exe " + exe,
		"kept write refused",
		"binary write refused",
		"marker none",
	} {
		if !strings.Contains(out, want) {
			t.Fatalf("first run's report lacks %q:\n%s", want, out)
		}
	}
	if strconv.Itoa(a.GID) == nogroup.Gid {
		t.Fatal("the user's group is nogroup, the kept folder's")
	}
	if !HasConfig(testUser, exe) {
		t.Fatalf("HasConfig is false after the user wrote %s", Account{Home: engineDir}.ConfigPath())
	}
	var st unix.Stat_t
	if err := unix.Stat(keptDir, &st); err != nil || st.Mode&0o7777 != 0o2771 {
		t.Fatalf("kept folder mode %o, want 2771 (only o+x added): %v", st.Mode&0o7777, err)
	}
	if err := unix.Stat(engineDir, &st); err != nil || st.Mode&0o7777 != 0o700 || int(st.Uid) != a.UID || int(st.Gid) != a.GID {
		t.Fatalf("engine folder mode %o owner %d:%d, want 0700 %d:%d: %v", st.Mode&0o7777, st.Uid, st.Gid, a.UID, a.GID, err)
	}
	if err := unix.Stat(exe, &st); err != nil || st.Uid != 0 {
		t.Fatalf("the binary is no longer root's: uid %d, %v", st.Uid, err)
	}

	// The computer is replaced: the folder stays, the user and group go.
	mustRun(t, "userdel", testUser)
	_ = exec.Command("groupdel", testUser).Run()
	if _, ok, _ := Lookup(testUser); ok {
		t.Fatal("the user is still there after userdel")
	}
	if _, err := user.LookupGroupId(strconv.Itoa(a.GID)); err == nil {
		t.Fatal("the group is still there after groupdel")
	}
	out = start(false)
	b, ok, err := Lookup(testUser)
	if err != nil || !ok || b.UID != a.UID || b.GID != a.GID {
		t.Fatalf("made again as %+v (%v, %v), first %+v", b, ok, err, a)
	}
	for _, want := range []string{"made OS user " + testUser + " again", "marker run 1", "kept write refused"} {
		if !strings.Contains(out, want) {
			t.Fatalf("second run's report lacks %q:\n%s", want, out)
		}
	}

	// A folder in another group than the user's (a setgid kept folder
	// hands its group down) is refused: the engine would run in it.
	mustRun(t, "chgrp", "nogroup", engineDir)
	if _, err := Prepare(context.Background(), testUser, exe, false, io.Discard); !errors.Is(err, ErrUIDTaken) || !strings.Contains(err.Error(), "group") {
		t.Fatalf("Prepare of a folder in nogroup = %v", err)
	}
	mustRun(t, "chgrp", strconv.Itoa(a.GID), engineDir)

	// A folder above bin that the user owns is refused: it could rename it
	// and plant another binary at the path root runs.
	mustRun(t, "chown", strconv.Itoa(a.UID), filepath.Dir(bin))
	if _, err := Prepare(context.Background(), testUser, exe, false, io.Discard); !errors.Is(err, ErrBinaryWritable) || !strings.Contains(err.Error(), filepath.Dir(bin)) {
		t.Fatalf("Prepare with %s the user's = %v", filepath.Dir(bin), err)
	}
	mustRun(t, "chown", "0", filepath.Dir(bin))

	// No engine folder: without create, nothing is made.
	none := filepath.Join(keptDir, "none", "bin", "basalt")
	if _, err := Prepare(context.Background(), testUser, none, false, io.Discard); !errors.Is(err, ErrNotSetUp) {
		t.Fatalf("Prepare without a folder = %v", err)
	}
	if _, err := os.Lstat(EngineDir(none)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Prepare without create made %s", EngineDir(none))
	}

	// A folder whose uid is another user's is refused.
	_ = exec.Command("userdel", "basaltother").Run()
	mustRun(t, "useradd", "--system", "--user-group", "--no-create-home", "--shell", "/usr/sbin/nologin", "basaltother")
	other := filepath.Join(keptDir, "other", "bin", "basalt")
	if err := os.MkdirAll(EngineDir(other), 0o700); err != nil {
		t.Fatal(err)
	}
	mustRun(t, "chown", "basaltother:basaltother", EngineDir(other))
	if _, err := Prepare(context.Background(), testUser, other, false, io.Discard); !errors.Is(err, ErrUIDTaken) || !strings.Contains(err.Error(), "basaltother") {
		t.Fatalf("Prepare of another user's folder = %v", err)
	}
}

// TestBotUserChild is the root process TestBotUserAsRoot starts, from the
// root-owned binary in the kept folder.
func TestBotUserChild(t *testing.T) {
	if os.Getenv(childEnv) != "1" {
		t.Skip("run by TestBotUserAsRoot")
	}
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	if exe, err = filepath.EvalSymlinks(exe); err != nil {
		t.Fatal(err)
	}
	a, err := Prepare(context.Background(), testUser, exe, os.Getenv(createEnv) == "true", os.Stdout)
	if err != nil {
		t.Fatal(err)
	}
	os.Setenv(childEnv, "")
	os.Setenv(reportEnv, "1")
	t.Fatal(Become(a, exe, []string{"-test.run=^TestBotUserReport$", "-test.v", "-test.count=1"}))
}

// TestBotUserReport runs as the user, from the same binary, after the exec.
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
	home := os.Getenv("HOME")
	cwd, _ := os.Getwd()
	fmt.Printf("home %s cwd %s\n", home, cwd)
	fmt.Printf("config %s sudo %s runtime %s\n", os.Getenv("XDG_CONFIG_HOME"), os.Getenv("SUDO_UID"), os.Getenv("XDG_RUNTIME_DIR"))
	exe, _ := os.Executable()
	fmt.Printf("exe %s\n", exe)
	if f, err := os.CreateTemp(keptDir, "x"); err == nil {
		f.Close()
		fmt.Println("kept write worked")
	} else {
		fmt.Println("kept write refused")
	}
	// Opening the running binary for writing fails anyway (ETXTBSY): try
	// its folder, a new file there and a rename over it.
	if f, err := os.CreateTemp(filepath.Dir(exe), "x"); err == nil {
		f.Close()
		fmt.Println("binary write worked")
	} else if err := os.Rename(exe, exe+".old"); err == nil {
		fmt.Println("binary write worked")
	} else {
		fmt.Println("binary write refused")
	}
	if b, err := os.ReadFile(filepath.Join(home, marker)); err == nil {
		fmt.Printf("marker %s\n", b)
	} else {
		fmt.Println("marker none")
	}
	if err := os.WriteFile(filepath.Join(home, marker), []byte("run 1"), 0o600); err != nil {
		t.Fatal(err)
	}
	a := Account{Home: home}
	if err := os.MkdirAll(filepath.Dir(a.ConfigPath()), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(a.ConfigPath(), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
}
