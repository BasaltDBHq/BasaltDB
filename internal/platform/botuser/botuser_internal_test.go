package botuser

import (
	"errors"
	"slices"
	"testing"
)

type fakeIDs struct {
	calls           []string
	uid, gid        int
	saved           int // the saved uid, kept by a setuid that does not drop it
	groups          []int
	failOn          string
	rootAgain       bool
	keepSavedAsRoot bool
}

func (f *fakeIDs) fail(call string) error {
	f.calls = append(f.calls, call)
	if f.failOn == call {
		return errors.New("EPERM")
	}
	return nil
}

func (f *fakeIDs) Setgroups(g []int) error {
	if err := f.fail("setgroups"); err != nil {
		return err
	}
	f.groups = g
	return nil
}

func (f *fakeIDs) Setgid(gid int) error {
	if err := f.fail("setgid"); err != nil {
		return err
	}
	f.gid = gid
	return nil
}

func (f *fakeIDs) Setuid(uid int) error {
	if uid == 0 && f.uid != 0 {
		f.calls = append(f.calls, "setuid(0)")
		if f.rootAgain {
			return nil
		}
		return errors.New("EPERM")
	}
	if err := f.fail("setuid"); err != nil {
		return err
	}
	f.uid, f.saved = uid, uid
	if f.keepSavedAsRoot {
		f.saved = 0
	}
	return nil
}

func (f *fakeIDs) Getresuid() (int, int, int) { return f.uid, f.uid, f.saved }
func (f *fakeIDs) Getresgid() (int, int, int) { return f.gid, f.gid, f.gid }
func (f *fakeIDs) Getgroups() ([]int, error)  { return f.groups, nil }

var bot = Account{Name: "basalt", UID: 990, GID: 990, Home: "/kept/app/basalt-engine"}

func TestDropGivesUpRootInOrder(t *testing.T) {
	f := &fakeIDs{groups: []int{0, 1}}
	if err := Drop(f, bot); err != nil {
		t.Fatal(err)
	}
	if want := []string{"setgroups", "setgid", "setuid", "setuid(0)"}; !slices.Equal(f.calls, want) {
		t.Fatalf("calls = %v, want %v", f.calls, want)
	}
	if !slices.Equal(f.groups, []int{990}) {
		t.Fatalf("groups = %v", f.groups)
	}
}

func TestDropFailsClosed(t *testing.T) {
	for _, c := range []struct {
		name string
		f    *fakeIDs
		is   error
	}{
		{"setgroups refused", &fakeIDs{failOn: "setgroups"}, nil},
		{"setgid refused", &fakeIDs{failOn: "setgid"}, nil},
		{"setuid refused", &fakeIDs{failOn: "setuid"}, nil},
		{"saved uid still root", &fakeIDs{keepSavedAsRoot: true}, ErrStillRoot},
		{"root can come back", &fakeIDs{rootAgain: true}, ErrStillRoot},
	} {
		t.Run(c.name, func(t *testing.T) {
			err := Drop(c.f, bot)
			if err == nil || (c.is != nil && !errors.Is(err, c.is)) {
				t.Fatalf("Drop = %v", err)
			}
		})
	}
	for _, a := range []Account{{Name: "root"}, {Name: "x", UID: 990}, {Name: "y", GID: 990}} {
		f := &fakeIDs{}
		if err := Drop(f, a); err == nil || len(f.calls) != 0 {
			t.Fatalf("Drop(%+v) = %v after %v", a, err, f.calls)
		}
	}
}

func TestEnvIsTheUsers(t *testing.T) {
	env := Env(bot, []string{
		"PATH=/usr/bin", "HOME=/root", "USER=root", "SUDO_UID=1000", "SUDO_USER=me",
		"XDG_RUNTIME_DIR=/run/user/0", "XDG_CONFIG_HOME=/root/.config", "BASALT_X=1",
	})
	want := []string{
		"PATH=/usr/bin", "BASALT_X=1", "HOME=/kept/app/basalt-engine", "USER=basalt", "LOGNAME=basalt",
		"XDG_CONFIG_HOME=/kept/app/basalt-engine/.config", "XDG_DATA_HOME=/kept/app/basalt-engine/.local/share",
		"XDG_STATE_HOME=/kept/app/basalt-engine/.local/state", "XDG_CACHE_HOME=/kept/app/basalt-engine/.cache",
	}
	if !slices.Equal(env, want) {
		t.Fatalf("Env =\n%v\nwant\n%v", env, want)
	}
}

func TestEngineDirIsBesideTheBinFolder(t *testing.T) {
	if got := EngineDir("/kept/app/bin/basalt"); got != "/kept/app/basalt-engine" {
		t.Fatalf("EngineDir = %s", got)
	}
	a := Account{Home: EngineDir("/kept/app/bin/basalt")}
	if got := a.ConfigPath(); got != "/kept/app/basalt-engine/.config/basalt/engine.json" {
		t.Fatalf("ConfigPath = %s", got)
	}
}

func TestChangeableByTheUser(t *testing.T) {
	for _, c := range []struct {
		name     string
		uid, gid int
		perm     uint32
		dir      bool
		want     bool
	}{
		{"root's 0755 folder", 0, 0, 0o755, true, false},
		{"a folder the user owns", bot.UID, 0, 0o755, true, true},
		{"a folder the user owns, sticky", bot.UID, 0, 0o1777, true, true},
		{"group-writable in the user's group", 0, bot.GID, 0o775, true, true},
		{"group-writable in another group", 0, 65534, 0o2770, true, false},
		{"other-writable", 0, 0, 0o777, true, true},
		{"other-writable, sticky (as /tmp)", 0, 0, 0o1777, true, false},
		{"an other-writable file", 0, 0, 0o757, false, true},
		{"a file with the sticky bit set", 0, 0, 0o1757, false, true},
	} {
		if got := changeable(bot, c.uid, c.gid, c.perm, c.dir); got != c.want {
			t.Errorf("%s: changeable = %v, want %v", c.name, got, c.want)
		}
	}
}
