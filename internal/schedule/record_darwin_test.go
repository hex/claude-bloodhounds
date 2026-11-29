// ABOUTME: Tests the schedule's install-record classifications against files in a temporary home.
// ABOUTME: Checks that both live and dangling skills symlinks follow the same stat rule.

package schedule

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCheckInstallDistinguishesMarketplaceRecords(t *testing.T) {
	for _, test := range []struct {
		name, file, errorText string
		state                 InstallState
	}{
		{"listed", `{"version":2,"plugins":{"example@market":[{"scope":"user"}]}}`, "", Listed},
		{"missing id", `{"version":2,"plugins":{"other@market":[{}]}}`, "", NotListed},
		{"empty entry", `{"version":2,"plugins":{"example@market":[]}}`, "", NotListed},
		{"missing plugins folder", "", "stat %s: no such file or directory", CannotTell},
		{"missing file", "", "stat %s: no such file or directory", CannotTell},
		{"unreadable file", `{"version":2,"plugins":{}}`, "open %s: permission denied", CannotTell},
		{"another version", `{"version":3,"plugins":{}}`, "installed_plugins.json has version 3, want 2", CannotTell},
		{"malformed file", `{"version":2,"plugins":`, "installed_plugins.json: unexpected end of JSON input", CannotTell},
		{"malformed entry", `{"version":2,"plugins":{"example@market":null}}`, "entry for example@market is not a list of records", CannotTell},
		{"file is directory", "", "%s is not a regular file", CannotTell},
		{"null plugins", `{"version":2,"plugins":null}`, "installed_plugins.json has no plugins object", CannotTell},
		{"missing version", `{"plugins":{}}`, "installed_plugins.json has no integer version", CannotTell},
		{"null record", `{"version":2,"plugins":{"example@market":[null]}}`, "entry for example@market is not a list of records", CannotTell},
	} {
		t.Run(test.name, func(t *testing.T) {
			home := t.TempDir()
			plugins := filepath.Join(home, ".claude", "plugins")
			path := filepath.Join(plugins, "installed_plugins.json")
			if test.name != "missing plugins folder" {
				makeRecordFolder(t, plugins)
			}
			if test.name == "file is directory" {
				makeRecordFolder(t, path)
			}
			if test.file != "" {
				if err := os.WriteFile(path, []byte(test.file), 0600); err != nil {
					t.Fatal(err)
				}
			}
			if test.name == "unreadable file" {
				if err := os.Chmod(path, 0); err != nil {
					t.Fatal(err)
				}
			}

			got, reason := CheckInstall(home, InstallRecord{Path: plugins, PluginID: "example@market"})
			wantReason := ""
			switch test.state {
			case NotListed:
				wantReason = "Claude Code no longer lists example@market as installed"
			case CannotTell:
				wantReason = "cannot tell whether example@market is installed (" +
					strings.ReplaceAll(test.errorText, "%s", path) + ")"
			}
			if got != test.state || reason != wantReason {
				t.Fatalf("CheckInstall = %v, %q, want %v, %q", got, reason, test.state, wantReason)
			}
		})
	}
}

func TestCheckInstallRejectsUnusableSkillsPaths(t *testing.T) {
	t.Run("parent is file", func(t *testing.T) {
		home := t.TempDir()
		skills := filepath.Join(home, ".claude", "skills")
		makeRecordFolder(t, filepath.Dir(skills))
		if err := os.WriteFile(skills, nil, 0600); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(skills, "example")
		state, reason := CheckInstall(home, InstallRecord{Path: path})
		want := "cannot tell whether " + path + " is installed (stat " + path + ": not a directory)"
		if state != CannotTell || reason != want {
			t.Fatalf("CheckInstall = %v, %q, want CannotTell, %q", state, reason, want)
		}
	})
	t.Run("outside skills", func(t *testing.T) {
		home := t.TempDir()
		path := filepath.Join(home, "example")
		makeRecordFolder(t, path)
		state, reason := CheckInstall(home, InstallRecord{Path: path})
		want := "cannot tell whether " + path + " is installed (expected a skills path under " +
			filepath.Join(home, ".claude", "skills") + ")"
		if state != CannotTell || reason != want {
			t.Fatalf("CheckInstall = %v, %q, want CannotTell, %q", state, reason, want)
		}
	})
}

func TestCheckInstallFollowsSkillsSymlinks(t *testing.T) {
	home := t.TempDir()
	path := filepath.Join(home, ".claude", "skills", "example")
	target := filepath.Join(home, "plugin")
	makeRecordFolder(t, filepath.Dir(path))
	record := InstallRecord{Path: path}

	for _, test := range []struct {
		step  string
		state InstallState
	}{
		{"missing", NotListed},
		{"live symlink", Listed},
		{"dangling symlink", NotListed},
	} {
		t.Run(test.step, func(t *testing.T) {
			switch test.step {
			case "live symlink":
				makeRecordFolder(t, target)
				if err := os.Symlink(target, path); err != nil {
					t.Fatal(err)
				}
			case "dangling symlink":
				if err := os.Remove(target); err != nil {
					t.Fatal(err)
				}
			}
			wantReason := ""
			if test.state == NotListed {
				wantReason = path + " no longer exists"
			}
			got, reason := CheckInstall(home, record)
			if got != test.state || reason != wantReason {
				t.Fatalf("CheckInstall = %v, %q, want %v, %q", got, reason, test.state, wantReason)
			}
		})
	}
}

func makeRecordFolder(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(path, 0700); err != nil {
		t.Fatal(err)
	}
}
