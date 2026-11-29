// ABOUTME: Exercises session-start note selection and replacement of a whole runtime copy.
// ABOUTME: Interrupted refreshes run in the test binary with the same temporary filesystem fixture.

package schedule

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

func (f scheduleFixture) goAgent(data string, record InstallRecord) {
	f.t.Helper()
	raw, err := AgentPlist(f.m.Home, data, record)
	if err != nil {
		f.t.Fatal(err)
	}
	f.put(f.agentPath(), string(raw), 0600)
}

func TestSessionRefreshMatchesDataAndRecordAndSkipsCopy(t *testing.T) {
	f := newScheduleFixture(t)
	copy := RuntimePath(f.m.Home)
	f.put(copy, "stale executable", 0700)
	own := InstallRecord{Path: f.root}
	f.goAgent(f.data, own)
	for _, root := range []string{"", filepath.Join(f.m.Home, "unaccepted")} {
		if note, err := f.m.Session(f.data, root); note != "" || err != nil {
			t.Fatalf("Session with root %q = %q, %v; want empty, nil", root, note, err)
		}
		f.contents(copy, "stale executable")
	}
	other := filepath.Join(f.m.Home, "other data")
	makeRecordFolder(t, other)
	if note, err := f.m.Session(other, f.root); note != "" || err != nil {
		t.Fatalf("Session for another data folder = %q, %v; want empty, nil", note, err)
	}
	f.contents(copy, "stale executable")

	fromCopy := f.m
	fromCopy.Executable = copy
	if note, err := fromCopy.Session(f.data, f.root); note != "" || err != nil {
		t.Fatalf("Session from the copy = %q, %v; want empty, nil", note, err)
	}
	f.contents(copy, "stale executable")

	alias := filepath.Join(f.m.Home, "data alias")
	if err := os.Symlink(f.data, alias); err != nil {
		t.Fatal(err)
	}
	if note, err := f.m.Session(alias, f.root); note != "" || err != nil {
		t.Fatalf("Session with a data alias = %q, %v; want empty, nil", note, err)
	}
	f.contents(copy, "current executable")
	f.calls()
}

func TestSessionNotesLeaveTheAgentAlone(t *testing.T) {
	f := newScheduleFixture(t)
	check := func(data, root, want string) {
		t.Helper()
		before, err := os.ReadFile(f.agentPath())
		if err != nil {
			t.Fatal(err)
		}
		note, err := f.m.Session(data, root)
		if note != want || err != nil {
			t.Fatalf("Session note = %q, %v; want %q, nil", note, err, want)
		}
		f.contents(f.agentPath(), string(before))
		requireAbsent(t, RuntimeFolder(f.m.Home))
		f.calls()
	}
	f.pythonAgent(f.data)
	check(f.data, f.root, "the daily scan still runs the old Python command; run /claude-bloodhounds:schedule install")
	other := filepath.Join(f.m.Home, "other data")
	makeRecordFolder(t, other)
	check(other, f.root, "")
	f.goAgent(f.data, InstallRecord{Path: filepath.Join(f.m.Home, ".claude", "skills", "missing")})
	check(f.data, f.root, "the daily scan belongs to an install Claude Code no longer lists, so it skips its scans; run /claude-bloodhounds:schedule install")
	f.goAgent(other, InstallRecord{Path: f.root})
	raw, err := os.ReadFile(f.agentPath())
	if err != nil {
		t.Fatal(err)
	}
	f.put(f.agentPath(), string(raw)+"\n", 0600)
	check(f.data, f.root, "the daily scan's agent file is from another version; run /claude-bloodhounds:schedule install")

	plugins := filepath.Join(f.m.Home, "plugins")
	root := filepath.Join(plugins, "cache", "market", "example", "one")
	f.m.Executable = filepath.Join(root, "bin", "bloodhounds")
	f.put(f.m.Executable, "executable", 0700)
	f.put(filepath.Join(plugins, "installed_plugins.json"), "{", 0600)
	f.goAgent(f.data, InstallRecord{Path: plugins, PluginID: "example@market"})
	check(f.data, root, "the daily scan cannot read example@market (installed_plugins.json: unexpected end of JSON input) and skips its scans")
}

func TestConcurrentSessionsRefreshOneWholeCopy(t *testing.T) {
	f := newScheduleFixture(t)
	f.goAgent(f.data, InstallRecord{Path: f.root})
	copy := RuntimePath(f.m.Home)
	f.put(copy, "stale executable", 0700)
	writing, release := make(chan struct{}), make(chan struct{})
	released := false
	defer func() {
		if !released {
			close(release)
		}
	}()
	m := f.m
	m.afterCopyStep = func(step copyStep) error {
		if step == copyWritten {
			close(writing)
			<-release
		}
		return nil
	}
	done := make(chan error, 1)
	go func() { _, err := m.Session(f.data, f.root); done <- err }()
	select {
	case <-writing:
	case err := <-done:
		t.Fatalf("first session ended before writing: %v", err)
	case <-time.After(5 * time.Second):
		t.Fatal("first session never staged the copy")
	}
	others := make(chan error, 7)
	for range 7 {
		go func() { _, err := f.m.Session(f.data, f.root); others <- err }()
	}
	for range 7 {
		select {
		case err := <-others:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("session waited for the runtime lock")
		}
	}
	f.contents(copy, "stale executable")
	close(release)
	released = true
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	f.contents(copy, "current executable")
	f.calls()
}

func TestKilledRefreshLeavesWholeCopyAndNextSessionFinishes(t *testing.T) {
	for _, step := range []copyStep{copyWritten, copySynced, copyRenamed} {
		t.Run(string(step), func(t *testing.T) {
			f := newScheduleFixture(t)
			f.goAgent(f.data, InstallRecord{Path: f.root})
			copy := RuntimePath(f.m.Home)
			f.put(copy, "stale executable", 0700)
			executable, err := os.Executable()
			if err != nil {
				t.Fatal(err)
			}
			child := exec.Command(executable, "-test.run=^TestSessionRefreshChild$")
			child.Env = append(os.Environ(), "BLOODHOUNDS_TEST_KILL_STEP="+string(step), "BLOODHOUNDS_TEST_HOME="+f.m.Home,
				"BLOODHOUNDS_TEST_EXECUTABLE="+f.m.Executable, "BLOODHOUNDS_TEST_DATA="+f.data, "BLOODHOUNDS_TEST_ROOT="+f.root,
				"BLOODHOUNDS_TEST_LAUNCHCTL="+f.m.Launchctl)
			output, err := child.CombinedOutput()
			var exit *exec.ExitError
			if !errors.As(err, &exit) || exit.Sys().(syscall.WaitStatus).Signal() != syscall.SIGKILL {
				t.Fatalf("refresh child = %v, %q; want SIGKILL", err, output)
			}
			want := "stale executable"
			if step == copyRenamed {
				want = "current executable"
			}
			f.contents(copy, want)
			if _, err := f.m.Session(f.data, f.root); err != nil {
				t.Fatal(err)
			}
			f.contents(copy, "current executable")
			entries, err := os.ReadDir(filepath.Dir(copy))
			if err != nil || len(entries) != 1 || entries[0].Name() != "bloodhounds" {
				t.Fatalf("runtime after retry = %v, %v; want one whole copy", entries, err)
			}
			f.calls()
		})
	}
}

func TestSessionRefreshChild(t *testing.T) {
	stop := copyStep(os.Getenv("BLOODHOUNDS_TEST_KILL_STEP"))
	if stop == "" {
		return
	}
	m := Manager{Home: os.Getenv("BLOODHOUNDS_TEST_HOME"), Executable: os.Getenv("BLOODHOUNDS_TEST_EXECUTABLE"),
		Launchctl: os.Getenv("BLOODHOUNDS_TEST_LAUNCHCTL"), Label: Label, UID: 702, Sleep: time.Sleep,
		afterCopyStep: func(step copyStep) error {
			if step == stop {
				return syscall.Kill(os.Getpid(), syscall.SIGKILL)
			}
			return nil
		}}
	if _, err := m.Session(os.Getenv("BLOODHOUNDS_TEST_DATA"), os.Getenv("BLOODHOUNDS_TEST_ROOT")); err != nil {
		t.Fatal(err)
	}
	t.Fatal("refresh did not reach the requested step")
}

func TestForeignNoticeNeedsAnAcceptedRootAndAConfirmedRemoval(t *testing.T) {
	f := newScheduleFixture(t)
	missing := InstallRecord{Path: filepath.Join(f.m.Home, ".claude", "skills", "missing")}
	for _, test := range []struct {
		name   string
		root   string
		record InstallRecord
		want   string
	}{
		{"no root", "", missing, ""},
		{"unaccepted root", filepath.Join(f.m.Home, "checkout"), missing, ""},
		{"unreadable foreign", f.root, InstallRecord{Path: filepath.Join(f.m.Home, "no plugins"), PluginID: "example@market"}, ""},
		{"confirmed removal", f.root, missing, "the daily scan belongs to an install Claude Code no longer lists, so it skips its scans; run /claude-bloodhounds:schedule install"},
	} {
		t.Run(test.name, func(t *testing.T) {
			f.goAgent(f.data, test.record)
			if got, err := f.m.Session(f.data, test.root); got != test.want || err != nil {
				t.Errorf("foreign notice = %q, %v; want %q, nil", got, err, test.want)
			}
			requireAbsent(t, RuntimeFolder(f.m.Home))
			f.calls()
		})
	}
}
