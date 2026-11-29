// ABOUTME: Exercises the daily scan's install gate, refusal paths and output on a temporary home and fake Mac.
// ABOUTME: The executable fixture stands in for the runtime copy and is never run.

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"claude-bloodhounds/internal/fakemac"
)

func TestScheduledScanRefusesAnExecutableOutsideTheRuntimeCopy(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home with spaces")
	copy := scheduledCopy(t, home)
	executable := filepath.Join(home, "outside binary")
	if err := os.WriteFile(executable, []byte("outside executable fixture\n"), 0700); err != nil {
		t.Fatal(err)
	}
	requireScheduledCopyRefusal(t, home, copy, executable)
}

func TestScheduledScanRefusesASymlinkInPlaceOfTheRuntimeCopy(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home with spaces")
	copy := scheduledCopy(t, home)
	if err := os.Remove(copy); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(home, "outside binary")
	if err := os.WriteFile(target, []byte("outside executable fixture\n"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, copy); err != nil {
		t.Fatal(err)
	}
	requireScheduledCopyRefusal(t, home, copy, target)
}

func requireScheduledCopyRefusal(t *testing.T, home, copy, executable string) {
	t.Helper()
	data := filepath.Join(home, "scan data")
	record := filepath.Join(home, ".claude", "skills", "example")
	if err := os.MkdirAll(record, 0700); err != nil {
		t.Fatal(err)
	}
	mac := fakemac.New(t)
	var stdout, stderr bytes.Buffer
	code := scanScheduled([]string{"--scheduled", "--data-dir", data, "--installed-as", record},
		executable, mac.Sources.Launchctl.Argv[0], home, 501, &stdout, &stderr, mac.Sources, scanTime, downFeeds())
	want := "claude-bloodhounds: scan --scheduled must run from " + copy + ".\n"
	if code != 2 || stdout.Len() != 0 || stderr.String() != want {
		t.Errorf("copy refusal = %d, %q, %q; want 2, empty stdout, %q", code, stdout.String(), stderr.String(), want)
	}
	if _, err := os.Stat(data); !os.IsNotExist(err) {
		t.Errorf("refused scan's data path: %v, want no such file", err)
	}
}

func TestScheduledScanRequiresExplicitFlags(t *testing.T) {
	home := t.TempDir()
	data := filepath.Join(home, "not created")
	record := filepath.Join(home, ".claude", "skills", "example")
	env := map[string]string{"HOME": home, "BLOODHOUNDS_DATA_DIR": data, "CLAUDE_PLUGIN_DATA": data}
	for _, args := range [][]string{
		{"--scheduled", "--data-dir", data},
		{"--scheduled", "--data-dir", data, "--plugin-id", "example@market"},
		{"--scheduled", "--installed-as", record},
		{"--scheduled", "--data-dir", data, "--installed-as", record, "--plugin-id="},
		{"--scheduled", "--installed-as", "--data-dir", data, record},
		{"--scheduled", "--data-dir", data, "--installed-as", record, "--data-dir", data},
		{"--scheduled", "--data-dir", data, "--installed-as", "-x"},
		{"--scheduled", "--data-dir", "-x", "--installed-as", record},
		{"--scheduled", "--data-dir", data, "--installed-as", "relative"},
		{"--scheduled", "--data-dir", data, "--scheduled", "--installed-as", record},
	} {
		var stdout, stderr bytes.Buffer
		code := run(append([]string{"scan"}, args...), env, &bytes.Buffer{}, &stdout, &stderr)
		if code != 2 || stdout.Len() != 0 || stderr.String() != usage+"\n" {
			t.Errorf("scan %q = %d, %q, %q, want 2, empty stdout and usage", args, code, stdout.String(), stderr.String())
		}
	}
	if _, err := os.Stat(data); !os.IsNotExist(err) {
		t.Fatalf("data path from the environment: %v, want no such file", err)
	}
}

func TestScheduledScanGoesIdleWithoutTouchingData(t *testing.T) {
	for _, test := range []struct {
		name, contents, reason string
	}{
		{"id missing", `{"version":2,"plugins":{"other@market":[{}]}}`, "Claude Code no longer lists example@market as installed"},
		{"empty entry", `{"version":2,"plugins":{"example@market":[]}}`, "Claude Code no longer lists example@market as installed"},
		{"skills missing", "", "%s no longer exists"},
		{"skills home missing .claude", "", "%s no longer exists"},
		{"plugins missing", "", "cannot tell whether example@market is installed (stat %s: no such file or directory)"},
		{"file missing", "", "cannot tell whether example@market is installed (stat %s: no such file or directory)"},
		{"file unreadable", `{"version":2,"plugins":{}}`, "cannot tell whether example@market is installed (open %s: permission denied)"},
		{"another version", `{"version":3,"plugins":{}}`, "cannot tell whether example@market is installed (installed_plugins.json has version 3, want 2)"},
		{"malformed file", `{"version":2,"plugins":`, "cannot tell whether example@market is installed (installed_plugins.json: unexpected end of JSON input)"},
	} {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			home := filepath.Join(root, "home O'Brien")
			copy := scheduledCopy(t, home)
			data := filepath.Join(home, "scan data")
			record := filepath.Join(home, ".claude", "plugins")
			path := filepath.Join(record, "installed_plugins.json")
			id := []string{"--plugin-id", "example@market"}
			reason := test.reason
			switch test.name {
			case "skills missing", "skills home missing .claude":
				record = filepath.Join(home, ".claude", "skills", "example")
				id = nil
				reason = fmt.Sprintf(test.reason, record)
			case "plugins missing", "file missing", "file unreadable":
				reason = fmt.Sprintf(test.reason, path)
			}
			if len(id) != 0 && test.name != "plugins missing" {
				if err := os.MkdirAll(record, 0700); err != nil {
					t.Fatal(err)
				}
			}
			if test.name == "skills missing" {
				if err := os.MkdirAll(filepath.Dir(record), 0700); err != nil {
					t.Fatal(err)
				}
			}
			if test.contents != "" {
				if err := os.WriteFile(path, []byte(test.contents), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if test.name == "file unreadable" {
				if err := os.Chmod(path, 0); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := os.Stat(data); !os.IsNotExist(err) {
				t.Fatalf("data path before scan: %v, want no such file", err)
			}
			mac := fakemac.New(t)
			launchctl, callsFile := recordingLaunchctl(t, home)
			var stdout, stderr bytes.Buffer
			args := append([]string{"--scheduled", "--data-dir", data, "--installed-as", record}, id...)
			uid := 501
			if test.name == "another version" {
				uid = 702
			}
			code := scanScheduled(args, copy, launchctl, home, uid, &stdout, &stderr, mac.Sources, scanTime, downFeeds())
			quotedHome := "'" + root + `/home O'"'"'Brien`
			want := "claude-bloodhounds: skipped the daily scan: " + reason +
				". To remove the daily scan, run /claude-bloodhounds:schedule uninstall from an installed bloodhounds; its logs stay in " +
				home + "/Library/Logs/claude-bloodhounds. Or run: " +
				fmt.Sprintf("launchctl bootout gui/%d/com.github.hex.claude-bloodhounds; rm -f ", uid) +
				quotedHome + "/Library/LaunchAgents/com.github.hex.claude-bloodhounds.plist'; rm -rf " +
				quotedHome + "/Library/Application Support/claude-bloodhounds/runtime'\n"
			if code != 0 || stdout.Len() != 0 || stderr.String() != want {
				t.Fatalf("scheduled scan = %d, %q, %q; want 0, empty stdout, %q", code, stdout.String(), stderr.String(), want)
			}
			if _, err := os.Stat(data); !os.IsNotExist(err) {
				t.Errorf("data path after idle scan: %v, want no such file", err)
			}
			claudeDir := filepath.Join(home, ".claude")
			for _, folder := range []struct {
				name, path string
				present    bool
			}{
				{".claude", claudeDir, test.name != "plugins missing" && test.name != "skills home missing .claude"},
				{"plugins", filepath.Join(claudeDir, "plugins"), len(id) != 0 && test.name != "plugins missing"},
				{"skills", filepath.Join(claudeDir, "skills"), test.name == "skills missing"},
			} {
				info, err := os.Lstat(folder.path)
				if folder.present && (err != nil || !info.IsDir()) {
					t.Errorf("%s folder after idle scan should be a directory: %v", folder.name, err)
				}
				if !folder.present && !os.IsNotExist(err) {
					t.Errorf("%s folder after idle scan should be absent: %v", folder.name, err)
				}
			}
			if calls := mac.Calls(); len(calls) != 0 {
				t.Errorf("idle scan ran commands %q, want none", calls)
			}
			if _, err := os.Lstat(callsFile); !os.IsNotExist(err) {
				t.Errorf("idle scan invoked fake launchctl: marker stat = %v, want no such file", err)
			}
		})
	}
}

func recordingLaunchctl(t *testing.T, home string) (script, calls string) {
	t.Helper()
	script = filepath.Join(home, "fake-launchctl")
	calls = filepath.Join(home, "launchctl.calls")
	const contents = `#!/bin/sh
printf '%s\n' "$*" >> "${0%/*}/launchctl.calls"
`
	if err := os.WriteFile(script, []byte(contents), 0700); err != nil {
		t.Fatal(err)
	}
	return script, calls
}

func TestListedScheduledScanUsesTheResolvedCopyAndScans(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home with spaces")
	copy := scheduledCopy(t, home)
	alias := filepath.Join(home, "copy alias")
	if err := os.Symlink(copy, alias); err != nil {
		t.Fatal(err)
	}
	data := filepath.Join(home, "scan data")
	record := filepath.Join(home, ".claude", "skills", "example")
	if err := os.MkdirAll(record, 0700); err != nil {
		t.Fatal(err)
	}
	mac := fakemac.New(t)
	sources := mac.Sources
	sources.Launchctl.Argv = []string{filepath.Join(home, "unused launchctl")}
	var stdout, stderr bytes.Buffer
	code := scanScheduled([]string{"--installed-as=" + record, "--scheduled", "--data-dir=" + data},
		alias, mac.Sources.Launchctl.Argv[0], home, 501, &stdout, &stderr, sources, scanTime, downFeeds())
	want := "bloodhounds: open findings 0 critical, 0 high, 0 medium, 0 low, 1 info; 1 new, 0 resolved, 0 suppressed. " +
		"KEV unavailable, 0 new KEV entries. Report: ~/scan data/report.md\n"
	if code != 0 || stdout.String() != want || stderr.Len() != 0 {
		t.Fatalf("scheduled scan = %d, %q, %q; want 0, %q, empty stderr", code, stdout.String(), stderr.String(), want)
	}
	if _, err := os.Stat(filepath.Join(data, "findings.json")); err != nil {
		t.Errorf("scheduled scan findings: %v", err)
	}
	if !slices.Contains(mac.Calls(), "launchctl print system/com.apple.smbd") {
		t.Error("listed scan did not run the fake Mac's launchctl collector")
	}
}

func scheduledCopy(t *testing.T, home string) string {
	t.Helper()
	path := filepath.Join(home, "Library", "Application Support", "claude-bloodhounds", "runtime", "bloodhounds")
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("runtime copy fixture\n"), 0700); err != nil {
		t.Fatal(err)
	}
	return path
}
