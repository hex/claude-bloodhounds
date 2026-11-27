// ABOUTME: The re-render check that ends phase 4: renders report.md from a snapshot.json and findings.json pair the Python
// ABOUTME: wrote on this Mac and compares bytes with the Python's report.md. Run with -tags rerender and the pair's folder.

//go:build rerender

package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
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

	if got == want {
		return
	}
	gotLines, wantLines := strings.Split(got, "\n"), strings.Split(want, "\n")
	for i := range max(len(gotLines), len(wantLines)) {
		line := func(lines []string) string {
			if i < len(lines) {
				return lines[i]
			}
			return "<no line>"
		}
		if line(gotLines) != line(wantLines) {
			t.Fatalf("report.md differs first at line %d (of %d rendered, %d written by the Python):\nrendered: %q\nPython:   %q",
				i+1, len(gotLines), len(wantLines), line(gotLines), line(wantLines))
		}
	}
}
