// ABOUTME: Tests the whole-file write every state file goes through.
// ABOUTME: A reader sees the old file or the new one, never part of either, and no one else can read it.
package store

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestAWriteReplacesTheFileWholeWithMode0600AndLeavesNoPartialFile(t *testing.T) {
	data := t.TempDir()
	path := filepath.Join(data, "report.md")
	if err := os.WriteFile(path, []byte("an earlier report, longer than the next one\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := WriteText(path, "# Report\n"); err != nil {
		t.Fatalf("WriteText: %v", err)
	}

	got, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "# Report\n" {
		t.Errorf("contents = %q, want %q", got, "# Report\n")
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode(); mode != 0o600 {
		t.Errorf("mode = %v, want -rw-------", mode)
	}
	entries, err := os.ReadDir(data)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, entry := range entries {
		names = append(names, entry.Name())
	}
	if !reflect.DeepEqual(names, []string{"report.md"}) {
		t.Errorf("data folder holds %q, want only report.md", names)
	}
}
