//go:build e2e

// ABOUTME: End-to-end check of a built bloodhounds binary: two real scans into a temporary data folder, then ten status runs.
// ABOUTME: Logs counts only, never machine data, apart from a failing command's own stderr. Needs the network for the feeds; run it with -tags e2e and -bloodhounds PATH.

package e2e

import (
	"bytes"
	"cmp"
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

// object is one JSON object read from the binary's files. Each key the test reads must be present,
// spelled exactly as the binary writes it, and non-null unless the format allows null.
type object struct {
	where  string
	fields map[string]json.RawMessage
}

func decodeObject(t *testing.T, where string, raw []byte) object {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || fields == nil {
		t.Fatalf("%s is not a JSON object", where)
	}
	return object{where, fields}
}

// read decodes key into into and reports whether the value was null, which only a nullable key may be.
func (o object) read(t *testing.T, key string, nullable bool, into any) bool {
	raw, ok := o.fields[key]
	if !ok {
		t.Fatalf("%s has no %q", o.where, key)
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
		if !nullable {
			t.Fatalf("%s.%s is null", o.where, key)
		}
		return true
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatalf("%s.%s is not a %T", o.where, key, into)
	}
	return false
}

func (o object) object(t *testing.T, key string) object {
	var raw json.RawMessage
	o.read(t, key, false, &raw)
	return decodeObject(t, o.where+"."+key, raw)
}

// states reads key as an object holding exactly the given settings, each on, off or unknown, and returns how many
// are not unknown.
func (o object) states(t *testing.T, key string, settings ...string) int {
	section := o.object(t, key)
	if len(section.fields) != len(settings) {
		t.Fatalf("%s.%s has %d settings, want %d", o.where, key, len(section.fields), len(settings))
	}
	known := 0
	for _, setting := range settings {
		var state string
		section.read(t, setting, false, &state)
		switch state {
		case "on", "off":
			known++
		case "unknown":
		default:
			t.Fatalf("%s.%s.%s is not on, off or unknown", o.where, key, setting)
		}
	}
	return known
}

func (o object) status(t *testing.T, key string) string {
	var status string
	o.object(t, key).read(t, "status", false, &status)
	if status == "" {
		t.Fatalf("%s.%s.status is empty", o.where, key)
	}
	return status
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

	snapshot := decodeObject(t, "snapshot.json", readFile(t, filepath.Join(data, "snapshot.json")))
	findings := decodeObject(t, "findings.json", readFile(t, filepath.Join(data, "findings.json")))
	var snapshotSchema, findingsSchema int
	snapshot.read(t, "schema", false, &snapshotSchema)
	findings.read(t, "schema", false, &findingsSchema)
	if snapshotSchema != 3 || findingsSchema != 3 {
		t.Fatalf("scan %d: schemas %d and %d, want 3 and 3", run, snapshotSchema, findingsSchema)
	}
	report, err := os.Stat(filepath.Join(data, "report.md"))
	if err != nil || report.Size() == 0 {
		t.Fatalf("scan %d: report.md is missing or empty: %v", run, err)
	}

	posture := snapshot.states(t, "posture", "filevault", "sip", "gatekeeper", "firewall", "stealth")
	sharing := snapshot.states(t, "sharing", "remote_login", "screen_sharing", "file_sharing", "remote_management")
	var updates, listeners, apps, errors, newKEV []json.RawMessage
	updatesUnknown := snapshot.read(t, "pending_updates", true, &updates)
	listenersUnknown := snapshot.read(t, "listeners", true, &listeners)
	snapshot.read(t, "apps", false, &apps)
	snapshot.read(t, "errors", false, &errors)
	brew := snapshot.object(t, "brew")
	var present bool
	brew.read(t, "present", false, &present)
	var vulns json.RawMessage
	vulnsUnknown := brew.read(t, "vulns", true, &vulns)
	brewText := "vulns unknown"
	if !vulnsUnknown {
		var complete bool
		decodeObject(t, "snapshot.json.brew.vulns", vulns).read(t, "complete", false, &complete)
		brewText = map[bool]string{true: "vulns complete", false: "vulns incomplete"}[complete]
	}
	if !present {
		brewText = "absent"
	}

	counts := findings.object(t, "counts")
	count := map[string]int{}
	for _, key := range []string{"critical", "high", "medium", "low", "info", "new", "resolved"} {
		var n int
		counts.read(t, key, false, &n)
		count[key] = n
	}
	findings.read(t, "new_kev", false, &newKEV)
	kev, epss, zeroWire := findings.status(t, "kev"), findings.status(t, "epss"), findings.status(t, "zero_wire")

	t.Logf("scan %d: %d s; posture known %d/5, sharing known %d/4, updates %s, listeners %s, apps %d, brew %s",
		run, seconds, posture, sharing, length(updates, updatesUnknown),
		length(listeners, listenersUnknown), len(apps), brewText)
	names := []string{}
	for i, raw := range errors {
		var collector string
		decodeObject(t, fmt.Sprintf("snapshot.json.errors[%d]", i), raw).read(t, "collector", false, &collector)
		if collector == "" {
			t.Fatalf("snapshot.json.errors[%d].collector is empty", i)
		}
		if !slices.Contains(names, collector) {
			names = append(names, collector)
		}
	}
	slices.Sort(names)
	t.Logf("  collector errors: %s", cmp.Or(strings.Join(names, ", "), "none"))
	t.Logf("  findings: %d critical, %d high, %d medium, %d low, %d info; %d new, %d resolved; KEV %s, EPSS %s, Zero Wire %s, %d new KEV entries",
		count["critical"], count["high"], count["medium"], count["low"], count["info"], count["new"], count["resolved"],
		kev, epss, zeroWire, len(newKEV))
	if run == 2 {
		if count["new"] != 0 {
			t.Fatalf("the second scan reported %d new findings", count["new"])
		}
		if len(newKEV) != 0 {
			t.Fatalf("the second scan reported %d new KEV entries", len(newKEV))
		}
	}
}

func status(t *testing.T, data string) {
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
			t.Fatalf("status printed %d bytes after two clean scans", stdout.Len())
		}
	}
	slices.Sort(times)
	t.Logf("status: prints nothing after the second scan; median %d ms, slowest %d ms over 10 runs",
		times[5].Milliseconds(), times[9].Milliseconds())
	if times[5] >= 300*time.Millisecond {
		t.Fatalf("status took %d ms in the median run", times[5].Milliseconds())
	}
}

func readFile(t *testing.T, path string) []byte {
	t.Helper()
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return body
}

func length(list []json.RawMessage, unknown bool) string {
	if unknown {
		return "unknown"
	}
	return fmt.Sprint(len(list))
}
