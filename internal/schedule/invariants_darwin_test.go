// ABOUTME: Exercises the schedule's ownership checks, lock ordering and launchctl limits.
// ABOUTME: Uses real temporary files and flocks, and records calls to the temporary fake launchctl.

package schedule

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	"claude-bloodhounds/internal/store"
)

func (f scheduleFixture) foreignListedAgent() {
	f.t.Helper()
	other := filepath.Join(f.m.Home, ".claude", "skills", "other")
	makeRecordFolder(f.t, other)
	f.goAgent(f.data, InstallRecord{Path: other})
}

func TestSessionDoesNotRefreshAnotherListedInstall(t *testing.T) {
	f := newScheduleFixture(t)
	f.foreignListedAgent()
	copy := RuntimePath(f.m.Home)
	f.put(copy, "foreign executable", 0700)
	if note, err := f.m.Session(f.data, f.root); note != "" || err != nil {
		t.Fatalf("Session = %q, %v; want empty, nil", note, err)
	}
	f.contents(copy, "foreign executable")
	f.calls()
}

func TestSessionRechecksTheAgentUnderTheRuntimeLock(t *testing.T) {
	f := newScheduleFixture(t)
	f.goAgent(f.data, InstallRecord{Path: f.root})
	copy := RuntimePath(f.m.Home)
	f.put(copy, "original executable", 0700)
	f.m.beforeRuntimeLock = f.foreignListedAgent
	if note, err := f.m.Session(f.data, f.root); note != "" || err != nil {
		t.Fatalf("Session after schedule changed = %q, %v; want empty, nil", note, err)
	}
	f.contents(copy, "original executable")
	f.calls()
}

func TestInstallRechecksTheRecordUnderTheRuntimeLock(t *testing.T) {
	f := newScheduleFixture(t)
	plugins := filepath.Join(f.m.Home, "custom plugins")
	f.root = filepath.Join(plugins, "cache", "market", "example", "1")
	f.m.Executable = filepath.Join(f.root, "bin", "bloodhounds")
	f.put(f.m.Executable, "current executable", 0700)
	record := filepath.Join(plugins, "installed_plugins.json")
	f.put(record, `{"version":2,"plugins":{"example@market":[{}]}}`, 0600)
	f.m.beforeRuntimeLock = func() { f.put(record, `{"version":2,"plugins":{}}`, 0600) }
	got, err := f.m.Install(f.data, f.root)
	var usage *store.UsageError
	want := "claude-bloodhounds: schedule install: Claude Code no longer lists example@market as installed."
	if got != "" || !errors.As(err, &usage) || err.Error() != want {
		t.Fatalf("Install after record changed = %q, %v; want empty, UsageError %q", got, err, want)
	}
	requireAbsent(t, f.agentPath())
	requireAbsent(t, RuntimeFolder(f.m.Home))
	f.calls()
}

func TestUninstallWaitsForTheRuntimeLock(t *testing.T) {
	f := newScheduleFixture(t)
	f.goAgent(f.data, InstallRecord{Path: f.root})
	beforeLock, done := make(chan struct{}), make(chan error, 1)
	m := f.m
	m.beforeRuntimeLock = func() { close(beforeLock) }
	returned := false
	err := f.m.withRuntimeLock(true, func() error {
		go func() {
			_, err := m.Uninstall(f.data)
			done <- err
		}()
		select {
		case <-beforeLock:
		case <-time.After(5 * time.Second):
			t.Fatal("uninstall did not reach the lock")
		}
		select {
		case err := <-done:
			t.Errorf("uninstall returned while another command held the runtime lock: %v", err)
			returned = true
		case <-time.After(150 * time.Millisecond):
		}
		f.calls()
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if returned {
		return
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("uninstall did not finish after runtime lock release")
	}
	requireAbsent(t, f.agentPath())
	f.calls("bootout gui/702/com.github.hex.claude-bloodhounds")
}

func (f scheduleFixture) denyAgentWrites() {
	f.t.Helper()
	dir := filepath.Dir(f.agentPath())
	if err := os.Chmod(dir, 0500); err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() {
		if err := os.Chmod(dir, 0700); err != nil {
			f.t.Error(err)
		}
	})
}

func TestInstallMigratesBeforeRewritingTheAgent(t *testing.T) {
	f := newScheduleFixture(t)
	f.legacy(f.data)
	f.pythonAgent(f.data)
	before, err := os.ReadFile(f.agentPath())
	if err != nil {
		t.Fatal(err)
	}
	f.denyAgentWrites()
	if _, err := f.m.Install(f.data, f.root); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("Install with an unwritable agent directory = %v; want permission denied", err)
	}
	requireAbsent(t, filepath.Join(f.data, "runtime"))
	requireAbsent(t, filepath.Join(f.data, ".runtime-old"))
	f.contents(f.agentPath(), string(before))
}

func TestUninstallMigratesBeforeDeletingTheAgent(t *testing.T) {
	f := newScheduleFixture(t)
	f.legacy(f.data)
	f.pythonAgent(f.data)
	before, err := os.ReadFile(f.agentPath())
	if err != nil {
		t.Fatal(err)
	}
	f.denyAgentWrites()
	if _, err := f.m.Uninstall(f.data); !errors.Is(err, os.ErrPermission) {
		t.Fatalf("Uninstall with an unwritable agent directory = %v; want permission denied", err)
	}
	requireAbsent(t, filepath.Join(f.data, "runtime"))
	requireAbsent(t, filepath.Join(f.data, ".runtime-old"))
	f.contents(f.agentPath(), string(before))
	f.calls("bootout gui/702/com.github.hex.claude-bloodhounds")
}

func TestMigrationDoesNotSweepAnotherGoAgentsDataFolder(t *testing.T) {
	f := newScheduleFixture(t)
	other := filepath.Join(f.m.Home, "other data")
	f.legacy(other)
	f.goAgent(other, InstallRecord{Path: f.root})
	if _, err := f.m.Install(f.data, f.root); err != nil {
		t.Fatal(err)
	}
	if target, err := os.Readlink(filepath.Join(other, "runtime")); err != nil || target != ".runtime-old" {
		t.Fatalf("the other Go agent's data runtime link = %q, %v; want .runtime-old, nil", target, err)
	}
	f.contents(filepath.Join(other, ".runtime-old", "bin", "bloodhounds"), "Python fixture")
	requireAbsent(t, filepath.Join(other, "runtime.lock"))
}

func TestMigrationLeavesARealDataRuntimeDirectory(t *testing.T) {
	f := newScheduleFixture(t)
	keep := filepath.Join(f.data, "runtime", "keep")
	f.put(keep, "unrelated", 0600)
	leftover := filepath.Join(f.data, ".runtime-interrupted")
	f.put(filepath.Join(leftover, "fixture"), "old stage", 0600)
	if _, err := f.m.Install(f.data, f.root); err != nil {
		t.Fatalf("Install with a real data runtime directory = %v; want nil", err)
	}
	f.contents(keep, "unrelated")
	requireAbsent(t, leftover)
}

func TestInstallStopsAfterFiveBusyBootstrapAttempts(t *testing.T) {
	f := newScheduleFixture(t)
	f.put(filepath.Join(f.m.Home, "bootstrap.failure"), "5\n", 0600)
	message, err := f.m.Install(f.data, f.root)
	want := "launchctl bootstrap gui/702 " + f.agentPath() + " exited 5: scripted failure"
	if message != "" || err == nil || err.Error() != want {
		t.Fatalf("Install = %q, %v; want empty, %q", message, err, want)
	}
	waits := []time.Duration{500 * time.Millisecond, time.Second, 1500 * time.Millisecond, 2 * time.Second, 2500 * time.Millisecond}
	if !reflect.DeepEqual(*f.waits, waits) {
		t.Fatalf("bootstrap waits = %d, want 5 with durations %v", len(*f.waits), waits)
	}
	call := "bootstrap gui/702 " + f.agentPath()
	f.calls("print gui/702/com.github.hex.claude-bloodhounds", call, call, call, call, call)
}

func TestLaunchctlUsesTheThirtySecondTimeout(t *testing.T) {
	f := newScheduleFixture(t)
	if got := f.m.launchctlTool().Timeout; got != 30*time.Second {
		t.Errorf("launchctl timeout = %v, want 30s", got)
	}
}

func TestInstallBootstrapsAnUnloadedAgentWithTheSameBytes(t *testing.T) {
	f := newScheduleFixture(t)
	f.goAgent(expectedPhysicalData(t, f.data), InstallRecord{Path: f.root})
	f.put(RuntimePath(f.m.Home), "current executable", 0700)
	got, err := f.m.Install(f.data, f.root)
	want := "installed the daily scan: " + f.agentPath() + " runs at 09:00 and at login"
	if got != want || err != nil {
		t.Fatalf("Install with identical unloaded agent = %q, %v; want %q, nil", got, err, want)
	}
	f.calls("print gui/702/com.github.hex.claude-bloodhounds", "bootstrap gui/702 "+f.agentPath())
}

func TestInstallCreatesTheOwnersLogsDirectory(t *testing.T) {
	f := newScheduleFixture(t)
	if _, err := f.m.Install(f.data, f.root); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(LogsFolder(f.m.Home))
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		t.Errorf("install logs directory = %v, %v; want an owner-only directory", info, err)
	}
}

func TestInstallRejectsCacheRootOneLevelOff(t *testing.T) {
	f := newScheduleFixture(t)
	plugins := filepath.Join(f.m.Home, "custom plugins")
	f.put(filepath.Join(plugins, "installed_plugins.json"), `{"version":2,"plugins":{"example@market":[{}]}}`, 0600)
	plugin := filepath.Join(plugins, "cache", "market", "example")
	for _, root := range []string{plugin, filepath.Join(plugin, "1", "extra")} {
		f.m.Executable = filepath.Join(root, "bin", "bloodhounds")
		f.put(f.m.Executable, "fixture", 0700)
		message, err := f.m.Install(f.data, root)
		var usage *store.UsageError
		want := "claude-bloodhounds: schedule install works from a plugin installed from a marketplace or kept in ~/.claude/skills; " + root + " is neither."
		if message != "" || !errors.As(err, &usage) || err.Error() != want {
			t.Errorf("Install with cache root one level off = %q, %v; want empty, UsageError %q", message, err, want)
		}
	}
	f.calls()
}

func TestInstallRestoresTheRuntimeLockMode(t *testing.T) {
	f := newScheduleFixture(t)
	lock := filepath.Join(filepath.Dir(RuntimeFolder(f.m.Home)), "runtime.lock")
	f.put(lock, "", 0600)
	if err := os.Chmod(lock, 0666); err != nil {
		t.Fatal(err)
	}
	before, err := os.Stat(lock)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.m.Install(f.data, f.root); err != nil {
		t.Fatal(err)
	}
	after, err := os.Stat(lock)
	if err != nil {
		t.Fatal(err)
	}
	if mode := after.Mode().Perm(); mode != 0600 || !os.SameFile(before, after) {
		t.Errorf("runtime lock mode = %04o, want existing lock with mode 0600", mode)
	}
}
