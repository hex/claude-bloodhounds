// ABOUTME: Tests the guard command through run: the hook's JSON in, a deny decision or nothing out.
// ABOUTME: Ported from tests/test_guard.py; the 256 KB timing cases live in internal/guard.
package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

var denied = []struct{ command, what string }{
	{"csrutil disable", "disables System Integrity Protection"},
	{"sudo csrutil authenticated-root disable", "disables System Integrity Protection"},
	{"/usr/bin/csrutil disable", "disables System Integrity Protection"},
	{"sudo spctl --master-disable", "turns off Gatekeeper"},
	{"spctl --global-disable", "turns off Gatekeeper"},
	{"sudo fdesetup disable -user admin", "turns off FileVault"},
	{"sudo profiles remove -identifier com.example.settings", "removes configuration profiles"},
	{"sudo profiles -R -p com.example.settings", "removes configuration profiles"},
	{"sudo launchctl bootout system/com.crowdstrike.falcond", "stops a security or management agent"},
	{"launchctl unload /Library/LaunchDaemons/com.jamf.management.daemon.plist", "stops a security or management agent"},
	{"sudo pkill -f JumpCloud", "stops a security or management agent"},
	{"sudo killall falcond", "stops a security or management agent"},
	{"kill -9 $(pgrep -f jamf)", "stops a security or management agent"},
	{"echo start && sudo csrutil disable", "disables System Integrity Protection"},
	{"bash -c 'spctl --master-disable'", "turns off Gatekeeper"},
	{"sudo /Applications/Falcon.app/Contents/Resources/falconctl unload", "unloads the CrowdStrike Falcon sensor"},
	{"sudo -u root spctl --master-disable", "turns off Gatekeeper"},
	{"nice -n 5 csrutil disable", "disables System Integrity Protection"},
	{"env -i fdesetup disable", "turns off FileVault"},
	{"command -p csrutil disable", "disables System Integrity Protection"},
	{"sudo -E nohup nice -n 10 csrutil disable", "disables System Integrity Protection"},
	{"if true; then spctl --master-disable; fi", "turns off Gatekeeper"},
	{"for i in 1 2; do sudo fdesetup disable; done", "turns off FileVault"},
	{"{ csrutil disable; }", "disables System Integrity Protection"},
	{"! csrutil disable", "disables System Integrity Protection"},
	{"bash -c 'sudo -u root csrutil disable'", "disables System Integrity Protection"},
	{"echo \"$(csrutil disable)\"", "disables System Integrity Protection"},
	{"bash <<'EOF'\ncsrutil disable\nEOF", "disables System Integrity Protection"},
	{"c'srutil' disable", "disables System Integrity Protection"},
	{"sudo jamf removeFramework", "removes the Jamf management framework"},
	{"sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate off", "turns off the application firewall"},
	{"systemextensionsctl uninstall X9E956P446 com.crowdstrike.falcon.Agent", "uninstalls a system extension"},
	{"env -S \"'csrutil' disable\"", "disables System Integrity Protection"},
	{"env -S '\"csrutil\" disable'", "disables System Integrity Protection"},
	{"env -S 'csrutil\\_disable'", "disables System Integrity Protection"},
	{"env -iS 'csrutil disable'", "disables System Integrity Protection"},
	{"env -S '-i csrutil disable'", "disables System Integrity Protection"},
	{"bash -c 'csrutil disable' -n", "disables System Integrity Protection"},
	{"bash -n +n -c 'csrutil disable'", "disables System Integrity Protection"},
	{"bash <<'EOF' # run it\ncsrutil disable\nEOF", "disables System Integrity Protection"},
	{"bash -norc -c 'csrutil disable'", "disables System Integrity Protection"},
	{"env -S 'A=\\  csrutil disable'", "disables System Integrity Protection"},
	{"bash -euo pipefail -c 'csrutil disable'", "disables System Integrity Protection"},
	{"echo `true #`; csrutil disable", "disables System Integrity Protection"},
	{"sudo spctl kext-consent disable", "turns off user approval of kernel extensions"},
	{"sudo profiles -D -f", "removes configuration profiles"},
	{"/usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate=off", "turns off the application firewall"},
	{"sudo falconctl uninstall --maintenance-token", "uninstalls the CrowdStrike Falcon sensor"},
	{"sudo launchctl kill SIGTERM system/com.jamf.management.daemon", "stops a security or management agent"},
	{"echo x`pkill -f jamf`", "stops a security or management agent"},
	// The guard matches text, so a command that only mentions a denied action is denied too: a search, a commit
	// message, a comment, a here-document, a syntax check, a process name that contains an agent's name, or a word that
	// contains kill.
	{"rg -n 'csrutil disable' .", "disables System Integrity Protection"},
	{"grep -rn \"spctl --master-disable\" docs/", "turns off Gatekeeper"},
	{"cat > notes.md <<'EOF'\nRun csrutil disable only from Recovery.\nEOF", "disables System Integrity Protection"},
	{"cat > notes.md <<EOF\ncsrutil disable\nEOF", "disables System Integrity Protection"},
	{"pkill -f falcon_app", "stops a security or management agent"},
	{"cat skills/brief/SKILL.md | grep jamf", "stops a security or management agent"},
	{"git commit -m \"csrutil disable notes\"", "disables System Integrity Protection"},
	{"ls # csrutil disable", "disables System Integrity Protection"},
	{"env -S \"'csrutil disable\"", "disables System Integrity Protection"},
	{"env -S 'echo #csrutil disable'", "disables System Integrity Protection"},
	{"kill -0 $$ # Jamf health check", "stops a security or management agent"},
	{"bash -n -c 'csrutil disable'", "disables System Integrity Protection"},
	{"sh -o noexec -c 'csrutil disable'", "disables System Integrity Protection"},
}

var allowed = []string{
	"brew upgrade examplelib",
	"git status",
	"csrutil status",
	"fdesetup status",
	"spctl --status",
	"profiles status -type enrollment",
	"launchctl list | grep falcon",
	"ps aux | grep -i crowdstrike",
	"git log --grep disable",
	"launchctl print system/com.example",
	"launchctl print system/com.example.remove.jamf",
	"command -v csrutil",
	"kill -0 12345",
}

type outcome struct {
	code           int
	stdout, stderr string
}

func runGuard(t *testing.T, payload any) outcome {
	t.Helper()
	input, err := json.Marshal(payload)
	if err != nil {
		t.Fatalf("marshal the hook input: %v", err)
	}
	var stdout, stderr strings.Builder
	code := run([]string{"guard"}, map[string]string{"PATH": "/usr/bin:/bin"}, strings.NewReader(string(input)), &stdout, &stderr)
	return outcome{code, stdout.String(), stderr.String()}
}

func bash(command string) map[string]any {
	return map[string]any{"session_id": "test", "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": command}}
}

func TestDeniesEachFormWithItsReason(t *testing.T) {
	for _, c := range denied {
		t.Run(c.command, func(t *testing.T) {
			result := runGuard(t, bash(c.command))
			if result.code != 0 || result.stderr != "" {
				t.Fatalf("exit %d, stderr %q; want exit 0 and no stderr", result.code, result.stderr)
			}
			var got any
			if err := json.Unmarshal([]byte(result.stdout), &got); err != nil {
				t.Fatalf("stdout %q is not JSON: %v", result.stdout, err)
			}
			want := map[string]any{"hookSpecificOutput": map[string]any{
				"hookEventName":      "PreToolUse",
				"permissionDecision": "deny",
				"permissionDecisionReason": "claude-bloodhounds blocked this command because it names an action " +
					"that " + c.what + ". If the user intends it, they can run the command themselves " +
					"in a terminal.",
			}}
			if !reflect.DeepEqual(got, want) {
				t.Errorf("stdout = %v, want %v", got, want)
			}
		})
	}
}

func TestOrdinaryCommandsPassSilently(t *testing.T) {
	for _, command := range allowed {
		t.Run(command, func(t *testing.T) {
			if result := runGuard(t, bash(command)); result != (outcome{0, "", ""}) {
				t.Errorf("got %+v, want exit 0 and no output", result)
			}
		})
	}
}

func TestAnUnknownCommandPrintsTheUsage(t *testing.T) {
	const usage = "usage: bloodhounds scan [--data-dir DIR]\n" +
		"       bloodhounds scan --scheduled --data-dir DIR --installed-as PATH [--plugin-id ID]\n" +
		"       bloodhounds status [--data-dir DIR]\n" +
		"       bloodhounds brief [--json] [--data-dir DIR]\n" +
		"       bloodhounds suppress FINGERPRINT --reason TEXT --days N [--data-dir DIR]\n" +
		"       bloodhounds schedule install --plugin-root DIR [--data-dir DIR]\n" +
		"       bloodhounds schedule status [--data-dir DIR]\n" +
		"       bloodhounds schedule uninstall [--data-dir DIR]\n" +
		"       bloodhounds data-dir [--data-dir DIR]\n" +
		"       bloodhounds guard\n"
	for _, args := range [][]string{nil, {""}, {"frobnicate"}, {"Guard"}} {
		var stdout, stderr strings.Builder
		code := run(args, map[string]string{}, strings.NewReader(""), &stdout, &stderr)
		if got := (outcome{code, stdout.String(), stderr.String()}); got != (outcome{2, "", usage}) {
			t.Errorf("run(%q) = %+v, want exit 2 and the usage on stderr", args, got)
		}
	}
}

func TestGuardIgnoresArgumentsAfterIt(t *testing.T) {
	var stdout, stderr strings.Builder
	input, err := json.Marshal(bash("csrutil status"))
	if err != nil {
		t.Fatalf("marshal the hook input: %v", err)
	}
	code := run([]string{"guard", "extra"}, map[string]string{}, strings.NewReader(string(input)), &stdout, &stderr)
	if got := (outcome{code, stdout.String(), stderr.String()}); got != (outcome{0, "", ""}) {
		t.Errorf("got %+v, want exit 0 and no output", got)
	}
}

func TestHookInputThatIsNotAJSONObjectFails(t *testing.T) {
	cases := []struct{ input, stderr string }{
		{"", "bloodhounds guard: the hook input is not JSON: unexpected end of JSON input\n"},
		{"{", "bloodhounds guard: the hook input is not JSON: unexpected end of JSON input\n"},
		{`{"tool_name": "Bash"} x`, "bloodhounds guard: the hook input is not JSON: invalid character 'x' after top-level value\n"},
		{"[]", "bloodhounds guard: the hook input is a JSON array, not an object\n"},
		{" null", "bloodhounds guard: the hook input is a JSON null, not an object\n"},
		{`{"tool_name": "Bash", "tool_input": "csrutil disable"}`, "bloodhounds guard: tool_input is a JSON string, not an object\n"},
		{`{"tool_name": "Bash", "tool_input": [1]}`, "bloodhounds guard: tool_input is a JSON array, not an object\n"},
		{`{"tool_name": "Bash", "tool_input": 1e400}`, "bloodhounds guard: tool_input is a JSON number, not an object\n"},
	}
	for _, c := range cases {
		t.Run(c.input, func(t *testing.T) {
			var stdout, stderr strings.Builder
			code := run([]string{"guard"}, map[string]string{}, strings.NewReader(c.input), &stdout, &stderr)
			if got := (outcome{code, stdout.String(), stderr.String()}); got != (outcome{1, "", c.stderr}) {
				t.Errorf("got %+v, want exit 1 and stderr %q", got, c.stderr)
			}
		})
	}
}

// Python reads tool_input as {} when it is false in Python's sense, and a command that is not a string as no command.
func TestHookInputWithNoCommandPassesSilently(t *testing.T) {
	for _, input := range []string{
		`{"tool_name": "Bash"}`,
		`{"tool_name": "Bash", "tool_input": null}`,
		`{"tool_name": "Bash", "tool_input": false}`,
		`{"tool_name": "Bash", "tool_input": 0}`,
		`{"tool_name": "Bash", "tool_input": -0.0e7}`,
		`{"tool_name": "Bash", "tool_input": ""}`,
		`{"tool_name": "Bash", "tool_input": [ ]}`,
		`{"tool_name": "Bash", "tool_input": {}}`,
		`{"tool_name": "Bash", "tool_input": {"command": ["csrutil disable"]}}`,
		`{"tool_name": "bash", "tool_input": {"command": "csrutil disable"}}`,
		`{"tool_name": ["Bash"], "tool_input": {"command": "csrutil disable"}}`,
		`{"tool_input": "csrutil disable"}`,
	} {
		t.Run(input, func(t *testing.T) {
			var stdout, stderr strings.Builder
			code := run([]string{"guard"}, map[string]string{}, strings.NewReader(input), &stdout, &stderr)
			if got := (outcome{code, stdout.String(), stderr.String()}); got != (outcome{0, "", ""}) {
				t.Errorf("got %+v, want exit 0 and no output", got)
			}
		})
	}
}

func TestOtherToolsPassSilently(t *testing.T) {
	result := runGuard(t, map[string]any{"tool_name": "Write", "tool_input": map[string]any{"file_path": "/tmp/x", "content": "csrutil disable"}})
	if result != (outcome{0, "", ""}) {
		t.Errorf("got %+v, want exit 0 and no output", result)
	}
}
