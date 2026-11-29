// ABOUTME: Tests the data-dir command and the --data-dir option: which folder each command uses when the variables and
// ABOUTME: the option disagree, where the option may stand, and the usage error for an option given wrong.
package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"claude-bloodhounds/internal/fakemac"
)

func TestDataDirPrintsTheFolderBloodhoundsDataDirThenTheOptionThenClaudePluginDataNames(t *testing.T) {
	cases := []struct {
		name   string
		args   []string
		env    map[string]string
		want   string
		absent []string
	}{
		{"the variable wins over the option", []string{"data-dir", "--data-dir", "option"},
			map[string]string{"BLOODHOUNDS_DATA_DIR": "variable", "CLAUDE_PLUGIN_DATA": "plugin"}, "variable",
			[]string{"option", "plugin"}},
		{"the option wins over the plugin's folder", []string{"data-dir", "--data-dir=option"},
			map[string]string{"CLAUDE_PLUGIN_DATA": "plugin"}, "option", []string{"plugin"}},
		{"an empty variable counts as unset", []string{"data-dir", "--data-dir", "option"},
			map[string]string{"BLOODHOUNDS_DATA_DIR": "", "CLAUDE_PLUGIN_DATA": "plugin"}, "option", []string{"plugin"}},
		{"the plugin's folder when nothing else names one", []string{"data-dir"},
			map[string]string{"CLAUDE_PLUGIN_DATA": "plugin"}, "plugin", nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			root := t.TempDir()
			at := func(name string) string { return filepath.Join(root, name) }
			args := append([]string{}, c.args...)
			for i, argument := range args {
				switch argument {
				case "option":
					args[i] = at("option")
				case "--data-dir=option":
					args[i] = "--data-dir=" + at("option")
				}
			}
			env := map[string]string{}
			for key, value := range c.env {
				if value != "" {
					value = at(value)
				}
				env[key] = value
			}
			var stdout, stderr bytes.Buffer

			code := run(args, env, &bytes.Buffer{}, &stdout, &stderr)

			if code != 0 || stdout.String() != at(c.want)+"\n" || stderr.String() != "" {
				t.Errorf("run(%q) = %d, stdout %q, stderr %q; want 0, %q, \"\"", args, code, stdout.String(), stderr.String(),
					at(c.want)+"\n")
			}
			if info, err := os.Stat(at(c.want)); err != nil || info.Mode().Perm() != 0o700 {
				t.Errorf("%s: %v, %v; want a folder of mode 0700", at(c.want), info, err)
			}
			for _, name := range c.absent {
				if _, err := os.Stat(at(name)); !os.IsNotExist(err) {
					t.Errorf("%s: %v; want no folder made for a name that lost", at(name), err)
				}
			}
		})
	}
}

func TestTheDataDirOptionMayStandAnywhereBeforeADoubleDash(t *testing.T) {
	cases := []struct {
		args       []string
		wantRest   []string
		wantOption string
	}{
		{[]string{"--data-dir", "/d", "fp", "--reason", "r", "--days", "2"}, []string{"fp", "--reason", "r", "--days", "2"}, "/d"},
		{[]string{"fp", "--reason", "r", "--data-dir=/d", "--days", "2"}, []string{"fp", "--reason", "r", "--days", "2"}, "/d"},
		{[]string{"--data-dir=/d", "--json"}, []string{"--json"}, "/d"},
		{[]string{"--data-dir=-x"}, nil, "-x"},
		{[]string{"--reason", "r", "--", "--data-dir=/d"}, []string{"--reason", "r", "--", "--data-dir=/d"}, ""},
		{[]string{"--", "--data-dir", "/d"}, []string{"--", "--data-dir", "/d"}, ""},
		{[]string{"--json"}, []string{"--json"}, ""},
	}
	for _, c := range cases {
		rest, option, ok := dataDirOption(c.args)
		if !ok || !reflect.DeepEqual(rest, c.wantRest) || option != c.wantOption {
			t.Errorf("dataDirOption(%q) = %q, %q, %v; want %q, %q, true", c.args, rest, option, ok, c.wantRest, c.wantOption)
		}
	}
}

func TestADataDirOptionGivenWrongPrintsTheUsageAndTouchesNothing(t *testing.T) {
	// A value such as -x, taken as a folder by mistake, would be made here, where the end of the test looks.
	working := t.TempDir()
	t.Chdir(working)
	data := t.TempDir()
	wrong := map[string][]string{
		"no value":                   {"--data-dir"},
		"an empty joined value":      {"--data-dir="},
		"an empty separate value":    {"--data-dir", ""},
		"a value that starts with -": {"--data-dir", "-x"},
		"the option twice":           {"--data-dir", data, "--data-dir=" + data},
	}
	commands := map[string][]string{
		"data-dir": {"data-dir"},
		"status":   {"status"},
		"brief":    {"brief", "--json"},
		"suppress": {"suppress", "sharing:remote_login", "--reason", "known", "--days", "7"},
	}
	for form, option := range wrong {
		for name, command := range commands {
			t.Run(name+", "+form, func(t *testing.T) {
				var stdout, stderr bytes.Buffer
				args := append(append([]string{}, command...), option...)

				code := run(args, map[string]string{"CLAUDE_PLUGIN_DATA": data}, &bytes.Buffer{}, &stdout, &stderr)

				if code != 2 || stdout.String() != "" || stderr.String() != usage+"\n" {
					t.Errorf("run(%q) = %d, stdout %q, stderr %q; want 2, \"\", the usage", args, code, stdout.String(), stderr.String())
				}
			})
		}
		t.Run("scan, "+form, func(t *testing.T) {
			mac := fakemac.New(t)
			var stdout, stderr bytes.Buffer

			code := scanCommand(option, map[string]string{"CLAUDE_PLUGIN_DATA": data}, &stdout, &stderr, mac.Sources, scanTime,
				downFeeds())

			if code != 2 || stdout.String() != "" || stderr.String() != usage+"\n" {
				t.Errorf("scan %q = %d, stdout %q, stderr %q; want 2, \"\", the usage", option, code, stdout.String(), stderr.String())
			}
			if calls := mac.Calls(); calls != nil {
				t.Errorf("the fake Mac ran %q", calls)
			}
		})
	}
	for _, folder := range []string{data, working} {
		if entries, err := os.ReadDir(folder); err != nil || len(entries) != 0 {
			t.Errorf("%s holds %v (%v); want nothing written", folder, entries, err)
		}
	}
}

func TestEachCommandReadsTheFolderTheOptionNames(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	data := filepath.Join(home, "data")
	mac := fakemac.New(t)
	var stdout, stderr bytes.Buffer

	code := scanCommand([]string{"--data-dir", data}, map[string]string{"HOME": home}, &stdout, &stderr, mac.Sources, scanTime,
		downFeeds())

	want := "bloodhounds: open findings 0 critical, 0 high, 0 medium, 0 low, 1 info; 1 new, 0 resolved, 0 suppressed. " +
		"KEV unavailable, 0 new KEV entries. Report: ~/data/report.md\n"
	if code != 0 || stdout.String() != want || stderr.String() != "" {
		t.Fatalf("scan --data-dir = %d, stdout %q, stderr %q; want 0, %q, \"\"", code, stdout.String(), stderr.String(), want)
	}
	text, err := os.ReadFile(filepath.Join(data, "findings.json"))
	if err != nil {
		t.Fatal(err)
	}
	var findings struct {
		Findings []struct{ Fingerprint string } `json:"findings"`
	}
	if err := json.Unmarshal(text, &findings); err != nil || len(findings.Findings) != 1 {
		t.Fatalf("findings.json: %v, %d findings; want the scan's one", err, len(findings.Findings))
	}
	// After that scan, each other command gives with the option what it gives with the variable.
	suppress := []string{"suppress", findings.Findings[0].Fingerprint, "--reason", "known", "--days", "1"}
	for _, command := range [][]string{{"status"}, {"brief", "--json"}, suppress} {
		var viaOption, viaVariable, errOption, errVariable bytes.Buffer
		optionCode := run(append(append([]string{}, command...), "--data-dir="+data), map[string]string{"HOME": home},
			&bytes.Buffer{}, &viaOption, &errOption)
		variableCode := run(command, map[string]string{"HOME": home, "BLOODHOUNDS_DATA_DIR": data}, &bytes.Buffer{},
			&viaVariable, &errVariable)
		if optionCode != variableCode || viaOption.String() != viaVariable.String() || errOption.String() != errVariable.String() {
			t.Errorf("%q with the option = %d, %q, %q; with the variable = %d, %q, %q", command, optionCode,
				viaOption.String(), errOption.String(), variableCode, viaVariable.String(), errVariable.String())
		}
		if optionCode != 0 || viaOption.String() == "" {
			t.Errorf("%q with the option = %d, %q, %q; want the command's own output", command, optionCode, viaOption.String(),
				errOption.String())
		}
	}
}
