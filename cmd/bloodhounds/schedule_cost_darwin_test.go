// ABOUTME: Measures ten session-status calls with a scheduled copy the size of the current release.
// ABOUTME: The first call must replace the stale bytes for the measurement to count.

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"claude-bloodhounds/internal/schedule"
	"claude-bloodhounds/internal/status"
)

func TestMeasureSessionStatusSHA256(t *testing.T) {
	if os.Getenv("BLOODHOUNDS_MEASURE_STATUS") != "1" {
		t.Skip("run the status budget measurement in isolation")
	}
	home := filepath.Join(t.TempDir(), "home with spaces")
	root := filepath.Join(home, ".claude", "skills", "example")
	data := filepath.Join(home, "scan data")
	executable := filepath.Join(root, "bin", "bloodhounds")
	runtime := schedule.RuntimePath(home)
	agent := filepath.Join(home, "Library", "LaunchAgents", schedule.Label+".plist")
	put := func(path string, content []byte, mode os.FileMode) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, content, mode); err != nil {
			t.Fatal(err)
		}
	}
	const size = 22_928_642
	payload := bytes.Repeat([]byte{0x83}, size)
	put(executable, payload, 0700)
	payload[0] = 0x84
	put(runtime, payload, 0700)
	payload[0] = 0x83
	raw, err := schedule.AgentPlist(home, data, schedule.InstallRecord{Path: root})
	if err != nil {
		t.Fatal(err)
	}
	put(agent, raw, 0600)
	fake, calls := recordingLaunchctl(t, home)
	manager := schedule.Manager{Home: home, Executable: executable, Launchctl: fake, Label: schedule.Label}
	env := map[string]string{"HOME": home, "BLOODHOUNDS_DATA_DIR": data, "CLAUDE_PLUGIN_ROOT": root}
	const want = "claude-bloodhounds: no scan report yet. Run /claude-bloodhounds:scan, or /claude-bloodhounds:schedule to scan daily."
	var worst time.Duration
	for i := 1; i <= 10; i++ {
		var stdout, stderr bytes.Buffer
		started := time.Now()
		code := statusWithSchedule(nil, env, &stdout, &stderr, scanTime, manager)
		elapsed := time.Since(started)
		worst = max(worst, elapsed)
		t.Logf("status %02d: %.3f ms", i, float64(elapsed)/float64(time.Millisecond))
		var report status.Note
		err := json.Unmarshal(stdout.Bytes(), &report)
		if code != 0 || stderr.Len() != 0 || err != nil || report.SystemMessage != want {
			t.Fatalf("status %d = %d, stderr %q, note %q, %v", i, code, stderr.String(), report.SystemMessage, err)
		}
		if i == 1 {
			copy, err := os.ReadFile(runtime)
			if err != nil || !bytes.Equal(copy, payload) {
				t.Fatalf("status run 1 did not replace the stale runtime bytes: %v", err)
			}
		}
	}
	if _, err := os.Lstat(calls); !os.IsNotExist(err) {
		t.Fatalf("session status called fake launchctl: %v", err)
	}
	t.Logf("worst: %.3f ms, budget: 300 ms", float64(worst)/float64(time.Millisecond))
	if worst > 300*time.Millisecond {
		t.Fatalf("session status exceeded the 300 ms budget: %v", worst)
	}
}
