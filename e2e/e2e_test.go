//go:build e2e

// ABOUTME: End-to-end check of a built bloodhounds binary: two real scans into a temporary data folder, then ten status runs.
// ABOUTME: Logs counts only, never machine data. Needs the network for the feeds; run it with -tags e2e and -bloodhounds PATH.

package e2e

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

var binary = flag.String("bloodhounds", "", "absolute path of the bloodhounds binary under test")

type snapshotFile struct {
	Schema         int                `json:"schema"`
	Posture        map[string]string  `json:"posture"`
	Sharing        map[string]string  `json:"sharing"`
	PendingUpdates *[]json.RawMessage `json:"pending_updates"`
	Listeners      *[]json.RawMessage `json:"listeners"`
	Apps           []json.RawMessage  `json:"apps"`
	Brew           struct {
		Present bool `json:"present"`
		Vulns   *struct {
			Complete bool `json:"complete"`
		} `json:"vulns"`
	} `json:"brew"`
	Errors []struct {
		Collector string `json:"collector"`
	} `json:"errors"`
}

type findingsFile struct {
	Schema int `json:"schema"`
	Counts struct {
		Critical int `json:"critical"`
		High     int `json:"high"`
		Medium   int `json:"medium"`
		Low      int `json:"low"`
		Info     int `json:"info"`
		New      int `json:"new"`
		Resolved int `json:"resolved"`
	} `json:"counts"`
	KEV      struct{ Status string } `json:"kev"`
	EPSS     struct{ Status string } `json:"epss"`
	ZeroWire struct{ Status string } `json:"zero_wire"`
	NewKEV   []json.RawMessage       `json:"new_kev"`
}

func TestTwoRealScansThenAQuietFastStatus(t *testing.T) {
	if *binary == "" || !filepath.IsAbs(*binary) {
		t.Fatalf("pass the binary under test as -bloodhounds /absolute/path, got %q", *binary)
	}
	data := t.TempDir()
	for run := 1; run <= 2; run++ {
		scan(t, data, run)
	}
	status(t, data)
}

func scan(t *testing.T, data string, run int) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	command := exec.CommandContext(ctx, *binary, "scan")
	command.Env = append(os.Environ(), "BLOODHOUNDS_DATA_DIR="+data)
	var stderr bytes.Buffer
	command.Stdout = new(bytes.Buffer)
	command.Stderr = &stderr
	start := time.Now()
	if err := command.Run(); err != nil {
		t.Fatalf("scan %d: %v, stderr %q", run, err, stderr.String())
	}
	seconds := int(time.Since(start).Seconds())

	var snapshot snapshotFile
	var findings findingsFile
	readJSON(t, filepath.Join(data, "snapshot.json"), &snapshot)
	readJSON(t, filepath.Join(data, "findings.json"), &findings)
	if snapshot.Schema != 3 || findings.Schema != 3 {
		t.Fatalf("scan %d: schemas %d and %d, want 3 and 3", run, snapshot.Schema, findings.Schema)
	}
	report, err := os.Stat(filepath.Join(data, "report.md"))
	if err != nil || report.Size() == 0 {
		t.Fatalf("scan %d: report.md is missing or empty: %v", run, err)
	}

	t.Logf("scan %d: %d s; posture known %d/5, sharing known %d/4, updates %s, listeners %s, apps %d, brew %s",
		run, seconds, known(snapshot.Posture), known(snapshot.Sharing), count(snapshot.PendingUpdates),
		count(snapshot.Listeners), len(snapshot.Apps), brew(snapshot))
	t.Logf("  collector errors: %s", collectorErrors(snapshot))
	c := findings.Counts
	t.Logf("  findings: %d critical, %d high, %d medium, %d low, %d info; %d new, %d resolved; KEV %s, EPSS %s, Zero Wire %s, %d new KEV entries",
		c.Critical, c.High, c.Medium, c.Low, c.Info, c.New, c.Resolved,
		findings.KEV.Status, findings.EPSS.Status, findings.ZeroWire.Status, len(findings.NewKEV))
	if run == 2 {
		if c.New != 0 {
			t.Fatalf("the second scan reported %d new findings", c.New)
		}
		if len(findings.NewKEV) != 0 {
			t.Fatalf("the second scan reported %d new KEV entries", len(findings.NewKEV))
		}
	}
}

func status(t *testing.T, data string) {
	t.Helper()
	times := make([]time.Duration, 0, 10)
	for range 10 {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		command := exec.CommandContext(ctx, *binary, "status")
		command.Env = []string{"PATH=/usr/bin:/bin", "BLOODHOUNDS_DATA_DIR=" + data}
		var stdout, stderr bytes.Buffer
		command.Stdout = &stdout
		command.Stderr = &stderr
		start := time.Now()
		err := command.Run()
		times = append(times, time.Since(start))
		cancel()
		if err != nil || stderr.Len() != 0 {
			t.Fatalf("status: %v, stderr %q", err, stderr.String())
		}
		if stdout.Len() != 0 {
			t.Fatalf("status printed %q after two clean scans", stdout.String())
		}
	}
	slices.Sort(times)
	t.Logf("status: prints nothing after the second scan; median %d ms, slowest %d ms over 10 runs",
		times[5].Milliseconds(), times[9].Milliseconds())
	if times[5] >= 300*time.Millisecond {
		t.Fatalf("status took %d ms in the median run", times[5].Milliseconds())
	}
}

func readJSON(t *testing.T, path string, into any) {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(body, into); err != nil {
		t.Fatalf("%s does not parse: %v", filepath.Base(path), err)
	}
}

func known(section map[string]string) int {
	n := 0
	for _, value := range section {
		if value != "unknown" {
			n++
		}
	}
	return n
}

func count(list *[]json.RawMessage) string {
	if list == nil {
		return "unknown"
	}
	return fmt.Sprint(len(*list))
}

func brew(snapshot snapshotFile) string {
	switch {
	case !snapshot.Brew.Present:
		return "absent"
	case snapshot.Brew.Vulns == nil:
		return "vulns unknown"
	case snapshot.Brew.Vulns.Complete:
		return "vulns complete"
	default:
		return "vulns incomplete"
	}
}

func collectorErrors(snapshot snapshotFile) string {
	names := []string{}
	for _, e := range snapshot.Errors {
		if !slices.Contains(names, e.Collector) {
			names = append(names, e.Collector)
		}
	}
	if len(names) == 0 {
		return "none"
	}
	slices.Sort(names)
	return strings.Join(names, ", ")
}
