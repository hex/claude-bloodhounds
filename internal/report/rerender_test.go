// ABOUTME: The re-render check that ends phase 4: renders report.md from a snapshot.json and findings.json pair the Python
// ABOUTME: wrote on this Mac and compares bytes with the Python's report.md. Run with -tags rerender and the pair's folder.

//go:build rerender

package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"claude-bloodhounds/internal/analyze"
	"claude-bloodhounds/internal/snapshot"
)

// rerenderFolder names the folder that holds the Python's snapshot.json, findings.json and report.md from one scan.
const rerenderFolder = "BLOODHOUNDS_RERENDER_DIR"

func readPair(t *testing.T, folder, name string) []byte {
	t.Helper()
	text, err := os.ReadFile(filepath.Join(folder, name))
	if err != nil {
		t.Fatalf("the re-render check needs %s: %v", name, err)
	}
	return text
}

// The files hold this Mac's inventory, so a difference is reported by its first line alone, never the whole report.
func TestTheReportRendersAsThePythonRenderedIt(t *testing.T) {
	folder := os.Getenv(rerenderFolder)
	if folder == "" {
		t.Fatalf("%s is not set: it must name the folder that holds the Python's snapshot.json, findings.json and report.md",
			rerenderFolder)
	}
	var snap snapshot.Snapshot
	if err := json.Unmarshal(readPair(t, folder, "snapshot.json"), &snap); err != nil {
		t.Fatalf("snapshot.json: %v", err)
	}
	var doc analyze.Doc
	if err := json.Unmarshal(readPair(t, folder, "findings.json"), &doc); err != nil {
		t.Fatalf("findings.json: %v", err)
	}
	want := string(readPair(t, folder, "report.md"))
	if doc.SnapshotTakenAt != snap.TakenAt {
		t.Fatalf("findings.json is of the snapshot taken at %s, but snapshot.json was taken at %s: the files are of two scans",
			doc.SnapshotTakenAt, snap.TakenAt)
	}

	got := Render(doc, snap)

	if d := firstDifference(got, want); d != nil {
		t.Fatalf("report.md differs first at line %d (of %d rendered, %d written by the Python):\nrendered: %s\nPython:   %s",
			d.line, d.renderedLines, d.pythonLines, d.rendered, d.python)
	}
}
