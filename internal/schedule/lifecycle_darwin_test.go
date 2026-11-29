// ABOUTME: Exercises schedule operations with a temporary home and a scripted launchctl.
// ABOUTME: The executable fixtures are read as bytes and never run.

package schedule

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"claude-bloodhounds/internal/plist"
	"claude-bloodhounds/internal/store"
)

type scheduleFixture struct {
	t          *testing.T
	m          Manager
	root, data string
	waits      *[]time.Duration
}

func newScheduleFixture(t *testing.T) scheduleFixture {
	t.Helper()
	home := filepath.Join(t.TempDir(), "home with spaces")
	plugin := filepath.Join(home, ".claude", "skills", "example")
	executable := filepath.Join(plugin, "bin", "bloodhounds")
	var waits []time.Duration
	f := scheduleFixture{t: t, root: plugin, data: filepath.Join(home, "scan data"), waits: &waits,
		m: Manager{Executable: executable, Launchctl: filepath.Join(home, "fake-launchctl"), Home: home, UID: 702,
			Label: "com.github.hex.claude-bloodhounds", Sleep: func(d time.Duration) { waits = append(waits, d) }}}
	f.put(executable, "current executable", 0700)
	makeRecordFolder(t, f.data)
	f.put(f.m.Launchctl, `#!/bin/sh
root="${0%/*}"
printf '%s\n' "$*" >> "$root/launchctl.calls"
if [ -f "$root/$1.failure" ]; then
  IFS= read -r code < "$root/$1.failure"
  printf '%s\n' 'scripted failure' >&2
  exit "$code"
fi
case "$1" in
  print) [ -f "$root/loaded" ] && exit 0; exit 113 ;;
  bootstrap)
    if [ -f "$root/bootstrap.busy" ]; then
      IFS= read -r busy < "$root/bootstrap.busy"
      if [ "$busy" -gt 0 ]; then
        printf '%s\n' "$((busy - 1))" > "$root/bootstrap.busy"
        exit 5
      fi
    fi
    : > "$root/loaded"
    exit 0 ;;
  bootout)
    if [ -f "$root/loaded" ]; then /bin/rm "$root/loaded"; exit 0; fi
    exit 3 ;;
esac
exit 99
`, 0700)
	return f
}

func (f scheduleFixture) put(path, text string, mode os.FileMode) {
	f.t.Helper()
	makeRecordFolder(f.t, filepath.Dir(path))
	if err := os.WriteFile(path, []byte(text), mode); err != nil {
		f.t.Fatal(err)
	}
}

func (f scheduleFixture) calls(want ...string) {
	f.t.Helper()
	path := filepath.Join(f.m.Home, "launchctl.calls")
	data, err := os.ReadFile(path)
	if len(want) == 0 && errors.Is(err, os.ErrNotExist) {
		return
	}
	if err != nil {
		f.t.Fatal(err)
	}
	if got := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n"); !reflect.DeepEqual(got, want) {
		f.t.Fatalf("launchctl calls = %q, want %q", got, want)
	}
	if err := os.Remove(path); err != nil {
		f.t.Fatal(err)
	}
}

func (f scheduleFixture) contents(path, want string) {
	f.t.Helper()
	data, err := os.ReadFile(path)
	if err != nil || string(data) != want {
		f.t.Fatalf("%s = %q, %v; want %q", path, data, err, want)
	}
}

func requireAbsent(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s absent: got %v", path, err)
	}
}

func (f scheduleFixture) legacy(data string) {
	f.t.Helper()
	f.put(filepath.Join(data, ".runtime-old", "bin", "bloodhounds"), "Python fixture", 0700)
	if err := os.Symlink(".runtime-old", filepath.Join(data, "runtime")); err != nil {
		f.t.Fatal(err)
	}
}

func (f scheduleFixture) pythonAgent(data string) {
	f.t.Helper()
	raw, err := os.ReadFile("testdata/python-agent.plist")
	if err != nil {
		f.t.Fatal(err)
	}
	raw = bytes.ReplaceAll(raw, []byte("/Users/example/.claude/plugins/data/claude-bloodhounds-inline"), []byte(data))
	raw = bytes.ReplaceAll(raw, []byte("/Users/example"), []byte(f.m.Home))
	f.put(f.agentPath(), string(raw), 0600)
}

func (f scheduleFixture) agentPath() string {
	return filepath.Join(f.m.Home, "Library", "LaunchAgents", "com.github.hex.claude-bloodhounds.plist")
}

func TestInstallMigratesPythonAndConverges(t *testing.T) {
	f := newScheduleFixture(t)
	oldData := filepath.Join(f.m.Home, "old data")
	f.legacy(oldData)
	f.legacy(f.data)
	f.pythonAgent(oldData)
	f.put(filepath.Join(f.m.Home, "loaded"), "", 0600)
	f.put(filepath.Join(f.m.Home, "bootstrap.busy"), "2\n", 0600)
	got, err := f.m.Install(f.data, f.root)
	want := "installed the daily scan: " + f.agentPath() + " runs at 09:00 and at login"
	if got != want || err != nil {
		t.Fatalf("Install = %q, %v; want %q, nil", got, err, want)
	}
	for _, data := range []string{f.data, oldData} {
		requireAbsent(t, filepath.Join(data, "runtime"))
		requireAbsent(t, filepath.Join(data, ".runtime-old"))
		if _, err := os.Stat(filepath.Join(data, "runtime.lock")); err != nil {
			t.Fatal(err)
		}
	}
	copy := filepath.Join(f.m.Home, "Library", "Application Support", "claude-bloodhounds", "runtime", "bloodhounds")
	f.contents(copy, "current executable")
	if info, err := os.Stat(copy); err != nil || info.Mode().Perm() != 0700 {
		t.Fatalf("runtime copy mode: %v, %v; want 0700", info, err)
	}
	args, env, err := plist.Read(f.agentPath(), "ProgramArguments", "EnvironmentVariables")
	wantArgs := []string{copy, "scan", "--scheduled", "--data-dir", expectedPhysicalData(t, f.data), "--installed-as", f.root}
	if !reflect.DeepEqual(args, wantArgs) || env != nil || err != nil {
		t.Fatalf("agent = %q, %v, %v; want %q, nil, nil", args, env, err, wantArgs)
	}
	service := "gui/702/com.github.hex.claude-bloodhounds"
	bootstrap := "bootstrap gui/702 " + f.agentPath()
	f.calls("print "+service, "bootout "+service, bootstrap, bootstrap, bootstrap)
	if !reflect.DeepEqual(*f.waits, []time.Duration{500 * time.Millisecond, time.Second}) {
		t.Fatalf("bootstrap sleeps = %v, want [500ms 1s]", *f.waits)
	}
	got, err = f.m.Install(f.data, f.root)
	if got != "the daily scan was already installed" || err != nil {
		t.Fatalf("reinstall = %q, %v; want already installed, nil", got, err)
	}
	f.calls("print " + service)

	if err := os.Remove(copy); err != nil {
		t.Fatal(err)
	}
	staged := filepath.Join(filepath.Dir(copy), ".bloodhounds-interrupted")
	f.put(staged, "partial", 0600)
	got, err = f.m.Install(f.data, f.root)
	if got != "the daily scan was already installed; refreshed its copy of the CLI" || err != nil {
		t.Fatalf("repair = %q, %v; want already installed and refreshed, nil", got, err)
	}
	f.contents(copy, "current executable")
	requireAbsent(t, staged)
	f.calls("print " + service)
}

func TestInstallRefusesUnknownOrUnlistedRootsAndCopies(t *testing.T) {
	for _, kind := range []string{"unknown", "unlisted", "copy", "another executable"} {
		t.Run(kind, func(t *testing.T) {
			f := newScheduleFixture(t)
			root := f.root
			var want string
			switch kind {
			case "unknown":
				root = filepath.Join(f.m.Home, "project", "skills", "example")
				f.m.Executable = filepath.Join(root, "bin", "bloodhounds")
				want = "claude-bloodhounds: schedule install works from a plugin installed from a marketplace or kept in ~/.claude/skills; " + root + " is neither."
			case "unlisted":
				plugins := filepath.Join(f.m.Home, "plugins")
				root = filepath.Join(plugins, "cache", "market", "example", "1")
				f.m.Executable = filepath.Join(root, "bin", "bloodhounds")
				f.put(filepath.Join(plugins, "installed_plugins.json"), `{"version":2,"plugins":{}}`, 0600)
				want = "claude-bloodhounds: schedule install: Claude Code no longer lists example@market as installed."
			case "copy":
				f.m.Executable = RuntimePath(f.m.Home)
				want = "bloodhounds: run this from the plugin, not from its copy in " + filepath.Dir(f.m.Executable)
			case "another executable":
				f.m.Executable = filepath.Join(f.m.Home, "another executable")
				want = "claude-bloodhounds: schedule install must run from " + filepath.Join(root, "bin", "bloodhounds") + "."
			}
			f.put(f.m.Executable, "fixture", 0700)
			_, err := f.m.Install(f.data, root)
			var usage *store.UsageError
			if !errors.As(err, &usage) || err.Error() != want {
				t.Fatalf("install refusal = %v, want UsageError %q", err, want)
			}
			f.calls()
		})
	}
}

func TestInstallUsesMarketplaceAndResolvedSkillsRecords(t *testing.T) {
	for _, kind := range []string{"marketplace", "resolved skills"} {
		t.Run(kind, func(t *testing.T) {
			f := newScheduleFixture(t)
			root := f.root
			record := []string{f.root}
			if kind == "marketplace" {
				plugins := filepath.Join(f.m.Home, "custom plugins")
				root = filepath.Join(plugins, "cache", "market", "example", "1")
				f.put(filepath.Join(plugins, "installed_plugins.json"),
					`{"version":2,"plugins":{"example@market":[{}]}}`, 0600)
				record = []string{plugins, "--plugin-id", "example@market"}
			} else {
				root = filepath.Join(f.m.Home, "checkout")
				if err := os.Rename(f.root, root); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(root, f.root); err != nil {
					t.Fatal(err)
				}
			}
			f.m.Executable = filepath.Join(root, "bin", "bloodhounds")
			f.put(f.m.Executable, "executable", 0700)
			if _, err := f.m.Install(f.data, root); err != nil {
				t.Fatal(err)
			}
			args, _, err := plist.Read(f.agentPath(), "ProgramArguments", "EnvironmentVariables")
			want := append([]string{RuntimePath(f.m.Home), "scan", "--scheduled", "--data-dir", expectedPhysicalData(t, f.data), "--installed-as"}, record...)
			if err != nil || !reflect.DeepEqual(args, want) {
				t.Fatalf("ProgramArguments = %q, %v; want %q, nil", args, err, want)
			}
		})
	}
}

func expectedPhysicalData(t *testing.T, path string) string {
	t.Helper()
	physical, err := filepath.EvalSymlinks(path)
	if err != nil {
		t.Fatal(err)
	}
	return physical
}

func TestNonzeroPrintMeansUnloadedForInstallAndStatus(t *testing.T) {
	for _, code := range []string{"3", "113", "125"} {
		t.Run(code, func(t *testing.T) {
			f := newScheduleFixture(t)
			f.put(filepath.Join(f.m.Home, "print.failure"), code+"\n", 0600)
			service := "gui/702/com.github.hex.claude-bloodhounds"
			message, err := f.m.Install(f.data, f.root)
			want := "installed the daily scan: " + f.agentPath() + " runs at 09:00 and at login"
			if err != nil || message != want {
				t.Errorf("Install with print exit %s = %q, %v; want %q, nil", code, message, err, want)
				f.goAgent(expectedPhysicalData(t, f.data), InstallRecord{Path: f.root})
			}
			message, err = f.m.Status(f.data, f.root)
			want = "the daily scan is installed at " + f.agentPath() + "; loaded: no; runs at 09:00 and at login; data folder: " +
				expectedPhysicalData(t, f.data) + "; copy of the CLI: current; logs: " + LogsFolder(f.m.Home)
			if err != nil || message != want {
				t.Errorf("Status with print exit %s = %q, %v; want %q, nil", code, message, err, want)
			}
			if !t.Failed() {
				f.calls("print "+service, "bootstrap gui/702 "+f.agentPath(), "print "+service)
			}
		})
	}
}
