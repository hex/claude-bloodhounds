// ABOUTME: Tests that every command that reads findings.json or suppressions.json refuses NaN, Infinity and -Infinity in
// ABOUTME: it, which JSON does not allow and Python's json read, with exit 1; the scan refuses before it runs a command.

//go:build darwin

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"claude-bloodhounds/internal/fakemac"
)

func TestNaNAndInfinityInAStateFileAreRefusedByEveryCommandThatReadsIt(t *testing.T) {
	values := []struct{ literal, why string }{
		{"NaN", "invalid character 'N' looking for beginning of value"},
		{"Infinity", "invalid character 'I' looking for beginning of value"},
		{"-Infinity", "invalid character 'I' in numeric literal"},
	}
	files := []struct {
		name     string
		text     func(findings, literal string) string
		commands [][]string
	}{
		// A key no command reads, so Python read on past the value.
		{"findings.json", func(findings, literal string) string {
			return strings.Replace(findings, "{", `{"note": `+literal+", ", 1)
		}, [][]string{{"status"}, {"brief"}, {"brief", "--json"},
			{"suppress", "sharing:remote_login", "--reason", "IT needs it", "--days", "30"}, {"scan"}}},
		{"suppressions.json", func(_, literal string) string {
			return `{"sharing:remote_login": {"reason": "IT needs it", "until": "2099-01-01T00:00:00Z", "score": ` + literal + "}}"
		}, [][]string{{"suppress", "sharing:remote_login", "--reason", "IT needs it", "--days", "30"}, {"scan"}}},
	}
	for _, value := range values {
		for _, state := range files {
			for _, command := range state.commands {
				t.Run(value.literal+" in "+state.name+" for "+strings.Join(command, " "), func(t *testing.T) {
					t.Parallel()
					mac := fakemac.New(t)
					mac.Respond("launchctl", "print system/com.openssh.sshd", fakemac.Response{Out: sshLoaded})
					data, env := scanned(t, mac, scanTime)
					findings, err := os.ReadFile(filepath.Join(data, "findings.json"))
					if err != nil {
						t.Fatal(err)
					}
					path := filepath.Join(data, state.name)
					if err := os.WriteFile(path, []byte(state.text(string(findings), value.literal)), 0o600); err != nil {
						t.Fatal(err)
					}
					// A fake Mac of its own, so the calls the scan above made do not count.
					second := fakemac.New(t)
					var code int
					var stdout, stderr strings.Builder
					if command[0] == "scan" {
						code = scanCommand(nil, env, &stdout, &stderr, second.Sources, scanTime, downFeeds())
					} else {
						code = run(command, env, strings.NewReader(""), &stdout, &stderr)
					}

					want := "bloodhounds: " + path + " is not valid JSON: " + value.why + "\n"
					if code != 1 || stdout.String() != "" || stderr.String() != want {
						t.Errorf("%v = %d, %q, %q; want 1, \"\", %q", command, code, stdout.String(), stderr.String(), want)
					}
					if calls := second.Calls(); calls != nil {
						t.Errorf("the fake Mac ran %q", calls)
					}
				})
			}
		}
	}
}
