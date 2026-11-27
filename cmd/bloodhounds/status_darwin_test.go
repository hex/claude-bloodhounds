// ABOUTME: Tests the status command (tests/test_status.py): what it prints with no report, the report path under home as
// ABOUTME: ~, a findings file of another schema refused by status and suppress, and that it runs no collector.

//go:build darwin

package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"claude-bloodhounds/internal/fakemac"
)

// listing names the files in folder with their modification times, in name order.
func listing(t *testing.T, folder string) []string {
	t.Helper()
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		info, err := entry.Info()
		if err != nil {
			t.Fatal(err)
		}
		names = append(names, entry.Name()+" "+info.ModTime().String())
	}
	slices.Sort(names)
	return names
}

// parsed is the JSON text parsed as Python's json.loads parses it.
func parsed(t *testing.T, text string) any {
	t.Helper()
	var value any
	if err := json.Unmarshal([]byte(text), &value); err != nil {
		t.Fatalf("not JSON: %v: %q", err, text)
	}
	return value
}

func TestAMissingReportSaysToScanOrSchedule(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	before := listing(t, data)
	var stdout, stderr bytes.Buffer

	code := run([]string{"status"}, map[string]string{"BLOODHOUNDS_DATA_DIR": data, "HOME": filepath.Join(root, "home")},
		&bytes.Buffer{}, &stdout, &stderr)

	if code != 0 || stderr.String() != "" {
		t.Fatalf("status = %d, stderr %q; want 0, \"\"", code, stderr.String())
	}
	want := map[string]any{
		"systemMessage": "claude-bloodhounds: no scan report yet. Run /claude-bloodhounds:scan, or /claude-bloodhounds:schedule to scan daily.",
		"hookSpecificOutput": map[string]any{
			"hookEventName": "SessionStart",
			"additionalContext": "claude-bloodhounds has no scan report on this Mac yet. Offer to run /claude-bloodhounds:scan, " +
				"or to install the daily scan with /claude-bloodhounds:schedule.",
		},
	}
	if got := parsed(t, stdout.String()); !reflect.DeepEqual(got, want) {
		t.Errorf("status printed %v, want %v", got, want)
	}
	if after := listing(t, data); !reflect.DeepEqual(after, before) {
		t.Errorf("the data folder holds %q after status, want %q", after, before)
	}
}

func TestTheReportPathNamesTheHomeFolderAsATilde(t *testing.T) {
	data, env := scanned(t, fakemac.New(t), scanTime)
	root := filepath.Dir(data)
	env["HOME"] = root
	var stdout, stderr bytes.Buffer

	code := statusCommand(nil, env, &stdout, &stderr, scanTime.Add(time.Hour))

	if code != 0 || stderr.String() != "" {
		t.Fatalf("status = %d, stderr %q; want 0, \"\"", code, stderr.String())
	}
	var note struct {
		HookSpecificOutput struct{ AdditionalContext string } `json:"hookSpecificOutput"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &note); err != nil {
		t.Fatalf("status printed %q: %v", stdout.String(), err)
	}
	context := note.HookSpecificOutput.AdditionalContext
	if !strings.Contains(context, " Report: ~/data/report.md. ") || strings.Contains(context, root) {
		t.Errorf("context = %q, want the report as ~/data/report.md and no %s", context, root)
	}
}

func TestAFindingsFileOfAnotherSchemaIsRefusedByStatusAndSuppress(t *testing.T) {
	mac := fakemac.New(t)
	mac.BrewVulns(fakemac.VulnsReport{Findings: []map[string]any{
		fakemac.Formula("examplelib", "1.0.0", fakemac.Vuln("CVE-2099-0801", "HIGH", "1.0.1"))}})
	data, env := scanned(t, mac, scanTime)
	root := filepath.Dir(data)
	path := filepath.Join(data, "findings.json")
	// The shape an earlier build wrote: schema 1, and brew-vuln findings without their formula.
	var earlier map[string]any
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(text, &earlier); err != nil {
		t.Fatal(err)
	}
	earlier["schema"] = 1
	for _, item := range earlier["findings"].([]any) {
		delete(item.(map[string]any), "formula")
	}
	if text, err = json.Marshal(earlier); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, text, 0o600); err != nil {
		t.Fatal(err)
	}
	refusal := " is not a schema 3 file, the only kind this version of claude-bloodhounds reads. Delete it and scan again."
	env["HOME"] = root
	var stdout, stderr bytes.Buffer

	code := statusCommand(nil, env, &stdout, &stderr, scanTime.Add(time.Hour))

	if code != 0 || stderr.String() != "" {
		t.Fatalf("status = %d, stderr %q; want 0, \"\"", code, stderr.String())
	}
	want := map[string]any{
		"systemMessage": "claude-bloodhounds: ~/data/findings.json" + refusal,
		"hookSpecificOutput": map[string]any{
			"hookEventName": "SessionStart",
			"additionalContext": "claude-bloodhounds cannot read ~/data/findings.json, which is not a schema 3 file. " +
				"Offer to delete it and run /claude-bloodhounds:scan.",
		},
	}
	if got := parsed(t, stdout.String()); !reflect.DeepEqual(got, want) {
		t.Errorf("status printed %v, want %v", got, want)
	}

	stdout.Reset()
	code = suppressCommand([]string{"brew-vuln:examplelib:CVE-2099-0801", "--reason", "accepted", "--days", "7"}, env, &stdout,
		&stderr, scanTime.Add(time.Hour))

	if wantErr := "bloodhounds: " + path + refusal + "\n"; code != 1 || stdout.String() != "" || stderr.String() != wantErr {
		t.Errorf("suppress = %d, stdout %q, stderr %q; want 1, \"\", %q", code, stdout.String(), stderr.String(), wantErr)
	}
	if _, err := os.Stat(filepath.Join(data, "suppressions.json")); !os.IsNotExist(err) {
		t.Errorf("suppressions.json after a refused suppress: %v, want none", err)
	}
}

func TestStatusRunsNoCollector(t *testing.T) {
	mac := fakemac.New(t)
	data, env := scanned(t, mac, scanTime)
	if err := os.Remove(filepath.Join(data, "snapshot.json")); err != nil {
		t.Fatal(err)
	}
	before, calls := listing(t, data), mac.Calls()
	var stdout, stderr bytes.Buffer

	started := time.Now()
	code := statusCommand(nil, env, &stdout, &stderr, scanTime.Add(31*time.Hour))
	elapsed := time.Since(started)

	if code != 0 || stderr.String() != "" {
		t.Fatalf("status = %d, stderr %q; want 0, \"\"", code, stderr.String())
	}
	var note struct {
		SystemMessage string `json:"systemMessage"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &note); err != nil || !strings.Contains(note.SystemMessage, "last scan") {
		t.Errorf("status printed %q, %v; want a systemMessage that names the last scan", stdout.String(), err)
	}
	if after := listing(t, data); !reflect.DeepEqual(after, before) {
		t.Errorf("the data folder holds %q after status, want %q", after, before)
	}
	if after := mac.Calls(); !reflect.DeepEqual(after, calls) {
		t.Errorf("the fake Mac ran %q during status", after[len(calls):])
	}
	if elapsed >= 10*time.Second {
		t.Errorf("status took %v, want under 10 s", elapsed)
	}
}

func TestStatusTakesNoArguments(t *testing.T) {
	var stdout, stderr bytes.Buffer

	code := run([]string{"status", "--json"}, map[string]string{}, &bytes.Buffer{}, &stdout, &stderr)

	if code != 2 || stdout.String() != "" || stderr.String() != usage+"\n" {
		t.Errorf("status --json = %d, stdout %q, stderr %q; want 2, \"\", the usage", code, stdout.String(), stderr.String())
	}
}
