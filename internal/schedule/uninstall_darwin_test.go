// ABOUTME: Checks the daily scan's explicit teardown and preservation of unrelated files.
// ABOUTME: A scripted launchctl proves a failed bootout leaves the schedule in place.

package schedule

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestUninstallBootsOutBeforeRemovingEitherCopy(t *testing.T) {
	f := newScheduleFixture(t)
	oldData := filepath.Join(f.m.Home, "old data")
	f.legacy(oldData)
	f.legacy(f.data)
	f.pythonAgent(oldData)
	copy := RuntimePath(f.m.Home)
	stage := filepath.Join(filepath.Dir(copy), ".bloodhounds-interrupted")
	log := filepath.Join(LogsFolder(f.m.Home), "scan.err.log")
	f.put(copy, "Go copy", 0700)
	f.put(stage, "unfinished", 0600)
	f.put(log, "scan log", 0600)
	unrelated := filepath.Join(oldData, "unrelated")
	f.put(unrelated, "unrelated", 0600)
	// The Python runtime may point outside the folder. Removing the link must leave its target alone.
	external := filepath.Join(f.m.Home, "external copy")
	f.put(filepath.Join(external, "keep"), "keep", 0600)
	if err := os.Remove(filepath.Join(oldData, "runtime")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(external, filepath.Join(oldData, "runtime")); err != nil {
		t.Fatal(err)
	}

	bootoutError := filepath.Join(f.m.Home, "bootout.failure")
	f.put(filepath.Join(f.m.Home, "loaded"), "", 0600)
	f.put(bootoutError, "9\n", 0600)
	got, err := f.m.Uninstall(f.data)
	wantErr := "launchctl bootout gui/702/com.github.hex.claude-bloodhounds exited 9: scripted failure"
	if got != "" || err == nil || err.Error() != wantErr {
		t.Fatalf("Uninstall after failed bootout = %q, %v; want empty, %q", got, err, wantErr)
	}
	f.calls("bootout gui/702/com.github.hex.claude-bloodhounds")
	for _, path := range []string{f.agentPath(), copy, stage, log, filepath.Join(f.data, "runtime"), filepath.Join(oldData, "runtime")} {
		if _, err := os.Lstat(path); err != nil {
			t.Errorf("after failed bootout, %s: %v", path, err)
		}
	}

	f.put(bootoutError, "113\n", 0600)
	lock := filepath.Join(filepath.Dir(RuntimeFolder(f.m.Home)), "runtime.lock")
	before, err := os.Stat(lock)
	if err != nil {
		t.Fatal(err)
	}
	got, err = f.m.Uninstall(f.data)
	want := "removed the daily scan; it belonged to " + oldData + "; scan results stay there"
	if got != want || err != nil {
		t.Fatalf("Uninstall = %q, %v; want %q, nil", got, err, want)
	}
	f.calls("bootout gui/702/com.github.hex.claude-bloodhounds")
	for _, path := range []string{f.agentPath(), RuntimeFolder(f.m.Home), LogsFolder(f.m.Home)} {
		requireAbsent(t, path)
	}
	after, err := os.Stat(lock)
	if err != nil || !os.SameFile(before, after) {
		t.Fatalf("uninstall replaced the runtime lock: %v", err)
	}
	for _, folder := range []string{f.data, oldData} {
		requireAbsent(t, filepath.Join(folder, "runtime"))
		requireAbsent(t, filepath.Join(folder, ".runtime-old"))
		if _, err := os.Stat(filepath.Join(folder, "runtime.lock")); err != nil {
			t.Fatal(err)
		}
	}
	f.contents(unrelated, "unrelated")
	f.contents(filepath.Join(external, "keep"), "keep")

	if err := os.Remove(bootoutError); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(f.m.Home, "loaded")); err != nil {
		t.Fatal(err)
	}
	if got, err := f.m.Uninstall(f.data); got != "no daily scan is installed" || err != nil {
		t.Fatalf("repeat Uninstall = %q, %v", got, err)
	}
	f.calls("print gui/702/com.github.hex.claude-bloodhounds")
}

func TestUninstallNamesAndLeavesUnexpectedRuntimeEntries(t *testing.T) {
	f := newScheduleFixture(t)
	other := filepath.Join(f.m.Home, "other data")
	makeRecordFolder(t, other)
	f.goAgent(other, InstallRecord{Path: f.root})
	f.put(filepath.Join(f.m.Home, "loaded"), "", 0600)
	dir := RuntimeFolder(f.m.Home)
	f.put(RuntimePath(f.m.Home), "Go copy", 0700)
	f.put(filepath.Join(dir, ".bloodhounds-interrupted"), "unfinished", 0600)
	f.put(filepath.Join(dir, "keep", "nested"), "not ours", 0600)
	f.put(filepath.Join(dir, "keep-too"), "not ours", 0600)
	f.put(filepath.Join(LogsFolder(f.m.Home), "scan.out.log"), "log", 0600)

	got, err := f.m.Uninstall(f.data)
	wantErr := "runtime " + dir + " still contains keep, keep-too"
	want := "removed the daily scan; it belonged to " + other + "; scan results stay there"
	if got != want || err == nil || err.Error() != wantErr {
		t.Fatalf("Uninstall = %q, %v; want %q, %q", got, err, want, wantErr)
	}
	f.calls("bootout gui/702/com.github.hex.claude-bloodhounds")
	requireAbsent(t, f.agentPath())
	requireAbsent(t, LogsFolder(f.m.Home))
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if !reflect.DeepEqual(names, []string{"keep", "keep-too"}) {
		t.Fatalf("runtime entries = %q", names)
	}
	f.contents(filepath.Join(dir, "keep", "nested"), "not ours")
	if _, err := os.Stat(filepath.Join(filepath.Dir(dir), "runtime.lock")); errors.Is(err, os.ErrNotExist) {
		t.Fatal("runtime lock was removed")
	}
}

func TestCleanDataNeverGetsAPythonRuntimeLock(t *testing.T) {
	f := newScheduleFixture(t)
	if _, err := f.m.Install(f.data, f.root); err != nil {
		t.Fatal(err)
	}
	lock := filepath.Join(f.data, "runtime.lock")
	requireAbsent(t, lock)
	f.calls("print gui/702/com.github.hex.claude-bloodhounds", "bootstrap gui/702 "+f.agentPath())
	if _, err := f.m.Uninstall(f.data); err != nil {
		t.Fatal(err)
	}
	requireAbsent(t, lock)
	f.calls("bootout gui/702/com.github.hex.claude-bloodhounds")
}

func TestUninstallCleansEachLeftoverAlone(t *testing.T) {
	for _, kind := range []string{"logs", "Python copy", "loaded agent", "empty runtime directory"} {
		t.Run(kind, func(t *testing.T) {
			f := newScheduleFixture(t)
			switch kind {
			case "logs":
				f.put(filepath.Join(LogsFolder(f.m.Home), "scan.err.log"), "scan log", 0600)
			case "Python copy":
				f.legacy(f.data)
			case "loaded agent":
				f.put(filepath.Join(f.m.Home, "loaded"), "", 0600)
			case "empty runtime directory":
				makeRecordFolder(t, RuntimeFolder(f.m.Home))
			}
			got, err := f.m.Uninstall(f.data)
			want := "removed the daily scan; scan results stay in " + f.data
			if err != nil || got != want {
				t.Fatalf("Uninstall with %s alone = %q, %v; want %q, nil", kind, got, err, want)
			}
			for _, path := range []string{RuntimeFolder(f.m.Home), LogsFolder(f.m.Home),
				filepath.Join(f.m.Home, "loaded"), filepath.Join(f.data, "runtime"), filepath.Join(f.data, ".runtime-old")} {
				requireAbsent(t, path)
			}
			const service = "gui/702/com.github.hex.claude-bloodhounds"
			if kind == "loaded agent" {
				f.calls("print "+service, "print "+service, "bootout "+service)
			} else {
				f.calls("bootout " + service)
			}
		})
	}
}

func TestUninstallRechecksLeftoversUnderTheRuntimeLock(t *testing.T) {
	f := newScheduleFixture(t)
	dir := RuntimeFolder(f.m.Home)
	makeRecordFolder(t, dir)
	f.m.beforeRuntimeLock = func() {
		if err := os.Remove(dir); err != nil {
			t.Fatal(err)
		}
	}
	got, err := f.m.Uninstall(f.data)
	if got != "no daily scan is installed" || err != nil {
		t.Fatalf("Uninstall after the last leftover disappeared = %q, %v; want no daily scan is installed, nil", got, err)
	}
	f.calls("print gui/702/com.github.hex.claude-bloodhounds")
}

func TestUninstallBootsOutBeforeDeletingWhenPrintWouldFail(t *testing.T) {
	f := newScheduleFixture(t)
	f.goAgent(f.data, InstallRecord{Path: f.root})
	agent, err := os.ReadFile(f.agentPath())
	if err != nil {
		t.Fatal(err)
	}
	copyPath := RuntimePath(f.m.Home)
	f.put(copyPath, "running copy", 0700)
	loaded := filepath.Join(f.m.Home, "loaded")
	f.put(loaded, "", 0600)
	f.put(filepath.Join(f.m.Home, "print.failure"), "125\n", 0600)
	bootoutError := filepath.Join(f.m.Home, "bootout.failure")
	f.put(bootoutError, "9\n", 0600)

	got, err := f.m.Uninstall(f.data)
	wantError := "launchctl bootout gui/702/com.github.hex.claude-bloodhounds exited 9: scripted failure"
	if got != "" || err == nil || err.Error() != wantError {
		t.Fatalf("Uninstall with print exit 125 and bootout exit 9 = %q, %v; want empty and %q", got, err, wantError)
	}
	f.calls("bootout gui/702/com.github.hex.claude-bloodhounds")
	f.contents(f.agentPath(), string(agent))
	f.contents(copyPath, "running copy")
	f.contents(loaded, "")

	if err := os.Remove(bootoutError); err != nil {
		t.Fatal(err)
	}
	got, err = f.m.Uninstall(f.data)
	want := "removed the daily scan; scan results stay in " + f.data
	if got != want || err != nil {
		t.Fatalf("Uninstall with print exit 125 and successful bootout = %q, %v; want %q, nil", got, err, want)
	}
	f.calls("bootout gui/702/com.github.hex.claude-bloodhounds")
	requireAbsent(t, f.agentPath())
	requireAbsent(t, copyPath)
	requireAbsent(t, loaded)
}
