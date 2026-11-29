// ABOUTME: Locks down the Go LaunchAgent bytes, argument order, and XML escaping.
// ABOUTME: Reads the committed Python fixture through the same property-list reader.

package schedule

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"claude-bloodhounds/internal/plist"
)

func TestGoAgentPlistEscapesStringsAndRoundTripsArguments(t *testing.T) {
	const home = `/Users/Home & <"'`
	const data = `/Users/Data & <"'`
	const plugins = `/Users/Plugins & <"'`
	got := AgentPlist(home, data, InstallRecord{Path: plugins, PluginID: `example&<"'@market`})
	const want = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key>
	<string>com.github.hex.claude-bloodhounds</string>
	<key>ProcessType</key>
	<string>Background</string>
	<key>ProgramArguments</key>
	<array>
		<string>/Users/Home &amp; &lt;&#34;&#39;/Library/Application Support/claude-bloodhounds/runtime/bloodhounds</string>
		<string>scan</string>
		<string>--scheduled</string>
		<string>--data-dir</string>
		<string>/Users/Data &amp; &lt;&#34;&#39;</string>
		<string>--installed-as</string>
		<string>/Users/Plugins &amp; &lt;&#34;&#39;</string>
		<string>--plugin-id</string>
		<string>example&amp;&lt;&#34;&#39;@market</string>
	</array>
	<key>RunAtLoad</key>
	<true/>
	<key>StandardErrorPath</key>
	<string>/Users/Home &amp; &lt;&#34;&#39;/Library/Logs/claude-bloodhounds/scan.err.log</string>
	<key>StandardOutPath</key>
	<string>/Users/Home &amp; &lt;&#34;&#39;/Library/Logs/claude-bloodhounds/scan.out.log</string>
	<key>StartCalendarInterval</key>
	<dict>
		<key>Hour</key>
		<integer>9</integer>
		<key>Minute</key>
		<integer>0</integer>
	</dict>
</dict>
</plist>
`
	if string(got) != want {
		t.Fatalf("LaunchAgent bytes = %q, want %q", got, want)
	}
	path := writeAgent(t, got)
	args, env, err := plist.Read(path, "ProgramArguments", "EnvironmentVariables")
	wantArgs := []string{home + "/Library/Application Support/claude-bloodhounds/runtime/bloodhounds",
		"scan", "--scheduled", "--data-dir", data, "--installed-as", plugins, "--plugin-id", `example&<"'@market`}
	if err != nil || !reflect.DeepEqual(args, wantArgs) || env != nil {
		t.Fatalf("Go plist = %q, %v, %v, want %q, nil, nil", args, env, err, wantArgs)
	}
}

func TestSkillsAgentAndPythonAgentHaveDifferentProgramArguments(t *testing.T) {
	path := writeAgent(t, AgentPlist("/Users/example", "/Users/example/data",
		InstallRecord{Path: "/Users/example/.claude/skills/example"}))
	goArgs, _, err := plist.Read(path, "ProgramArguments", "EnvironmentVariables")
	wantGo := []string{"/Users/example/Library/Application Support/claude-bloodhounds/runtime/bloodhounds",
		"scan", "--scheduled", "--data-dir", "/Users/example/data", "--installed-as", "/Users/example/.claude/skills/example"}
	if err != nil || !reflect.DeepEqual(goArgs, wantGo) {
		t.Fatalf("skills plist args = %q, %v, want %q, nil", goArgs, err, wantGo)
	}

	pythonArgs, env, err := plist.Read("testdata/python-agent.plist", "ProgramArguments", "EnvironmentVariables")
	wantEnv := map[string]string{"BLOODHOUNDS_DATA_DIR": "/Users/example/.claude/plugins/data/claude-bloodhounds-inline"}
	if err != nil || len(pythonArgs) < 2 || pythonArgs[0] != "/bin/sh" || pythonArgs[1] != "-c" ||
		!reflect.DeepEqual(env, wantEnv) {
		t.Fatalf("Python plist = %q, %q, %v, want /bin/sh -c prefix, %q, nil", pythonArgs, env, err, wantEnv)
	}
}

func writeAgent(t *testing.T, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "agent.plist")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
