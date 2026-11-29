// ABOUTME: Measures standalone session status, including process startup and the first runtime copy refresh.
// ABOUTME: A first launch with no agent separates startup from refresh and steady-state timings.

package main

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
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
	if err := os.MkdirAll(filepath.Dir(executable), 0700); err != nil {
		t.Fatal(err)
	}
	fake, calls := recordingLaunchctl(t, home)
	linkerFlags := "-X 'main.scheduleLaunchctlPath=" + fake + "'"
	build := exec.Command("go", "build", "-ldflags", linkerFlags, "-o", executable, "./cmd/bloodhounds")
	build.Dir = "../.."
	if output, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, output)
	}
	built, err := os.ReadFile(executable)
	if err != nil {
		t.Fatal(err)
	}
	env := []string{"HOME=" + home, "BLOODHOUNDS_DATA_DIR=" + data, "CLAUDE_PLUGIN_ROOT=" + root, "TMPDIR=" + os.Getenv("TMPDIR")}
	measure := func(label string) time.Duration {
		t.Helper()
		cmd := exec.Command(executable, "status")
		cmd.Env = env
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		started := time.Now()
		stdout, err := cmd.Output()
		elapsed := time.Since(started)
		t.Logf("%s: %.3f ms", label, float64(elapsed)/float64(time.Millisecond))
		var report status.Note
		decodeErr := json.Unmarshal(stdout, &report)
		const want = "claude-bloodhounds: no scan report yet. Run /claude-bloodhounds:scan, or /claude-bloodhounds:schedule to scan daily."
		if err != nil || stderr.Len() != 0 || decodeErr != nil || report.SystemMessage != want {
			t.Fatalf("%s: %v, stderr %q, note %q, decode error %v", label, err, stderr.String(), report.SystemMessage, decodeErr)
		}
		return elapsed
	}
	measure("first launch")
	if _, err := os.Lstat(runtime); !os.IsNotExist(err) {
		t.Fatalf("first launch with no agent touched the runtime copy: %v", err)
	}

	stale := make([]byte, 22_928_642)
	if _, err := rand.Read(stale); err != nil {
		t.Fatal(err)
	}
	put(runtime, stale, 0700)
	raw, err := schedule.AgentPlist(home, data, schedule.InstallRecord{Path: root})
	if err != nil {
		t.Fatal(err)
	}
	put(agent, raw, 0600)
	t.Logf("standalone executable: %d bytes; initial random runtime: %d bytes", len(built), len(stale))
	measure("refresh")
	copy, err := os.ReadFile(runtime)
	if err != nil || !bytes.Equal(copy, built) {
		t.Fatalf("refresh did not replace the random runtime with the standalone executable: %v", err)
	}
	var worst time.Duration
	for i := 1; i <= 9; i++ {
		worst = max(worst, measure(fmt.Sprintf("steady %02d", i)))
	}
	if _, err := os.Lstat(calls); !os.IsNotExist(err) {
		t.Fatalf("session status called fake launchctl: %v", err)
	}
	t.Logf("worst steady: %.3f ms, budget: 300 ms", float64(worst)/float64(time.Millisecond))
}
