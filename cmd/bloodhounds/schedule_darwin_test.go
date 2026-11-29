// ABOUTME: Checks the schedule CLI and its SessionStart output without invoking a hook.
// ABOUTME: Lifecycle subprocesses in tests use a fixture path in the temporary home.

package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"claude-bloodhounds/internal/schedule"
	"claude-bloodhounds/internal/status"
	"claude-bloodhounds/internal/store"
)

func TestStatusPrintsThePythonScheduleNoticeInTheSessionNote(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home with spaces")
	data := filepath.Join(home, "scan data")
	agent := filepath.Join(home, "Library", "LaunchAgents", schedule.Label+".plist")
	if err := os.MkdirAll(filepath.Dir(agent), 0700); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile("../../internal/schedule/testdata/python-agent.plist")
	if err != nil {
		t.Fatal(err)
	}
	raw = bytes.ReplaceAll(raw, []byte("/Users/example/.claude/plugins/data/claude-bloodhounds-inline"), []byte(data))
	if err = os.WriteFile(agent, raw, 0600); err != nil {
		t.Fatal(err)
	}
	m := schedule.Manager{Home: home, Label: schedule.Label, Launchctl: filepath.Join(home, "fake-launchctl")}
	var stdout, stderr bytes.Buffer
	code := statusWithSchedule(nil, map[string]string{"BLOODHOUNDS_DATA_DIR": data, "HOME": home}, &stdout, &stderr, scanTime, m)
	var note status.Note
	err = json.Unmarshal(stdout.Bytes(), &note)
	want := "claude-bloodhounds: no scan report yet. Run /claude-bloodhounds:scan, or /claude-bloodhounds:schedule to scan daily.\n" +
		"the daily scan still runs the old Python command; run /claude-bloodhounds:schedule install"
	if code != 0 || stderr.Len() != 0 || err != nil || note.SystemMessage != want {
		t.Fatalf("status = %d, stderr %q, note %q, %v; want 0, empty stderr, %q, nil", code, stderr.String(), note.SystemMessage, err, want)
	}
}

func TestScheduleInstallRequiresPluginRootFlag(t *testing.T) {
	for _, tail := range [][]string{{"/path"}, {"--bogus"}, {"--plugin-root="}, {"--plugin-root", "-x"}} {
		t.Run(tail[0], func(t *testing.T) {
			home := t.TempDir()
			data := filepath.Join(home, "not created")
			env := map[string]string{"HOME": home, "BLOODHOUNDS_DATA_DIR": data}
			var stdout, stderr bytes.Buffer
			code := run(append([]string{"schedule", "install"}, tail...), env, &bytes.Buffer{}, &stdout, &stderr)
			if code != 2 || stdout.Len() != 0 || stderr.String() != usage+"\n" {
				t.Errorf("schedule install %q = %d, %q, %q; want 2, empty stdout and usage", tail, code, stdout.String(), stderr.String())
			}
			if _, err := os.Lstat(data); !os.IsNotExist(err) {
				t.Errorf("invalid install touched the data folder: %v", err)
			}
		})
	}
}

func TestScheduleUninstallReportsMalformedAgentOnOneStdoutLine(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home with spaces")
	agent := filepath.Join(home, "Library", "LaunchAgents", schedule.Label+".plist")
	if err := os.MkdirAll(filepath.Dir(agent), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(agent, []byte("bad plist"), 0600); err != nil {
		t.Fatal(err)
	}
	fake, calls := recordingLaunchctl(t, home)
	m := schedule.Manager{Home: home, Launchctl: fake, Label: schedule.Label, UID: 702}
	data := filepath.Join(home, "data")
	var stdout, stderr bytes.Buffer
	code := scheduleAction([]string{"uninstall", "--data-dir", data}, nil, &stdout, &stderr, m)
	want := "bloodhounds: removed the daily scan; scan results stay in " + data +
		"; could not read the agent file: property list \"" + agent + "\": it is neither an XML nor a binary property list\n"
	if code != 0 || stdout.String() != want || stderr.Len() != 0 {
		t.Errorf("uninstall malformed agent = %d, %q, %q; want 0, %q, empty stderr", code, stdout.String(), stderr.String(), want)
	}
	if _, err := os.Lstat(agent); !os.IsNotExist(err) {
		t.Errorf("malformed agent still exists: %v", err)
	}
	if got, err := os.ReadFile(calls); err != nil ||
		string(got) != "print gui/702/com.github.hex.claude-bloodhounds\nbootout gui/702/com.github.hex.claude-bloodhounds\n" {
		t.Errorf("launchctl calls = %q, %v; want print then bootout", got, err)
	}
}

func TestScheduleUninstallWithoutAnAgentCreatesOnlyTheDataFolder(t *testing.T) {
	home := t.TempDir()
	fake, calls := recordingLaunchctl(t, home)
	handle, err := os.OpenFile(fake, os.O_WRONLY|os.O_APPEND, 0700)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := handle.WriteString("exit 113\n"); err != nil {
		handle.Close()
		t.Fatal(err)
	}
	if err := handle.Close(); err != nil {
		t.Fatal(err)
	}
	m := schedule.Manager{Home: home, Launchctl: fake, Label: schedule.Label, UID: 702}
	data := filepath.Join(home, "not created")
	var stdout, stderr bytes.Buffer
	code := scheduleAction([]string{"uninstall", "--data-dir", data}, nil, &stdout, &stderr, m)
	if code != 0 || stdout.String() != "bloodhounds: no daily scan is installed\n" || stderr.Len() != 0 {
		t.Errorf("uninstall without an agent = %d, %q, %q; want 0 and the no-schedule line", code, stdout.String(), stderr.String())
	}
	info, err := os.Stat(data)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		t.Errorf("uninstall data folder = %v, %v; want a directory with mode 0700", info, err)
	}
	if got, err := os.ReadFile(calls); err != nil ||
		string(got) != "print gui/702/com.github.hex.claude-bloodhounds\n" {
		t.Errorf("launchctl calls = %q, %v; want one print", got, err)
	}
	for _, path := range []string{filepath.Join(data, "runtime.lock"), filepath.Join(home, "Library")} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			t.Errorf("uninstall without an agent created %s: %v", path, err)
		}
	}
}

func TestScheduleUninstallUsesTheStandardDataFolderCheck(t *testing.T) {
	home := t.TempDir()
	data := filepath.Join(home, "data")
	if err := os.Mkdir(data, 0700); err != nil {
		t.Fatal(err)
	}
	wantCode := 2
	if err := os.Chown(data, os.Getuid()+1, -1); err != nil {
		t.Logf("cannot assign the test directory to another UID: %v; comparing the shared folder check on a plain file", err)
		if err := os.Remove(data); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(data, []byte("not a directory"), 0600); err != nil {
			t.Fatal(err)
		}
		wantCode = 1
	}
	env := map[string]string{"BLOODHOUNDS_DATA_DIR": data}
	_, err := store.DataDir(env, "")
	if err == nil {
		t.Fatal("the ordinary data folder check accepted the fixture")
	}
	var refusal *store.UsageError
	if (wantCode == 2) != errors.As(err, &refusal) {
		t.Fatalf("ordinary data folder check = %T %v, want exit %d", err, err, wantCode)
	}
	want := err.Error() + "\n"
	if wantCode == 1 {
		want = "bloodhounds: " + want
	}
	fake, calls := recordingLaunchctl(t, home)
	m := schedule.Manager{Home: home, Label: schedule.Label, Launchctl: fake}
	var stdout, stderr bytes.Buffer
	code := scheduleAction([]string{"uninstall"}, env, &stdout, &stderr, m)
	if code != wantCode || stdout.Len() != 0 || stderr.String() != want {
		t.Errorf("uninstall data folder refusal = %d, %q, %q; want %d, empty stdout, %q", code, stdout.String(), stderr.String(), wantCode, want)
	}
	if _, err := os.Lstat(calls); !os.IsNotExist(err) {
		t.Errorf("data folder refusal called launchctl: %v", err)
	}
}

func TestStatusKeepsItsNoteWhenRefreshFails(t *testing.T) {
	t.Run("refresh only", func(t *testing.T) {
		assertStatusNotesWhenRefreshFails(t, false)
	})
	t.Run("another version", func(t *testing.T) {
		assertStatusNotesWhenRefreshFails(t, true)
	})
}

func assertStatusNotesWhenRefreshFails(t *testing.T, changedTemplate bool) {
	t.Helper()
	home := t.TempDir()
	root := filepath.Join(home, ".claude", "skills", "example")
	data := filepath.Join(home, "scan data")
	executable := filepath.Join(root, "bin", "bloodhounds")
	agent := filepath.Join(home, "Library", "LaunchAgents", schedule.Label+".plist")
	runtime := schedule.RuntimeFolder(home)
	put := func(path string, raw []byte) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, raw, 0600); err != nil {
			t.Fatal(err)
		}
	}
	put(executable, []byte("fixture"))
	put(runtime, []byte("obstructing file"))
	raw, err := schedule.AgentPlist(home, data, schedule.InstallRecord{Path: root})
	if err != nil {
		t.Fatal(err)
	}
	if changedTemplate {
		raw = append(raw, '\n')
	}
	put(agent, raw)
	fake, calls := recordingLaunchctl(t, home)
	m := schedule.Manager{Home: home, Executable: executable, Launchctl: fake, Label: schedule.Label}
	var stdout, stderr bytes.Buffer
	env := map[string]string{"HOME": home, "CLAUDE_PLUGIN_ROOT": root, "BLOODHOUNDS_DATA_DIR": data}
	code := statusWithSchedule(nil, env, &stdout, &stderr, scanTime, m)
	var note status.Note
	decodeErr := json.Unmarshal(stdout.Bytes(), &note)
	want := "claude-bloodhounds: no scan report yet. Run /claude-bloodhounds:scan, or /claude-bloodhounds:schedule to scan daily.\n"
	if changedTemplate {
		want += "the daily scan's agent file is from another version; run /claude-bloodhounds:schedule install\n"
	}
	want += "the daily scan's copy could not be refreshed: " + runtime + " is not a directory"
	if code != 0 || stderr.Len() != 0 || decodeErr != nil || note.SystemMessage != want {
		t.Errorf("status with failed refresh = %d, stderr %q, note %q, decode %v; want 0 and %q", code, stderr.String(), note.SystemMessage, decodeErr, want)
	}
	if _, err := os.Lstat(calls); !os.IsNotExist(err) {
		t.Errorf("status called launchctl: %v", err)
	}
}

func TestLocalSessionStatusHasNoLaunchctlExecutable(t *testing.T) {
	m, err := localSchedule(map[string]string{"HOME": t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	if m.Launchctl != "" {
		t.Errorf("session status carries launchctl executable %q, want an empty path", m.Launchctl)
	}
}
