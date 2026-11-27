// ABOUTME: Tests reading a state file, which refuses one of another schema, and paths written with the home folder as ~.
// ABOUTME: The expected strings are written out, not computed.
package store

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// Python's read_state compares the schema with ==, so 3.0 is schema 3 and the text "3" or true is not.
func TestAStateFileOfAnotherSchemaIsRefusedAndOneOfSchema3Read(t *testing.T) {
	data := t.TempDir()
	path := filepath.Join(data, "findings.json")
	for _, text := range []string{`{"schema": 3}`, `{"schema": 3.0, "findings": []}`} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if state, err := ReadState(path); err != nil || state == nil || string(state.Text) != text {
			t.Errorf("ReadState(%s) = %v, %v; want the file read", text, state, err)
		}
	}
	refusal := "bloodhounds: " + path + " is not a schema 3 file, the only kind this version of claude-bloodhounds reads. " +
		"Delete it and scan again."
	for _, text := range []string{`{"schema": 1}`, `{"schema": "3"}`, `{"schema": true}`, `{}`, `[3]`} {
		if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := ReadState(path)
		var schemaErr *SchemaError
		var dataErr *DataError
		if !errors.As(err, &schemaErr) || !errors.As(err, &dataErr) || err.Error() != refusal || dataErr.Error() != refusal {
			t.Errorf("ReadState(%s) = %v, want a *SchemaError, which is a *DataError, %q", text, err, refusal)
		}
	}
	if state, err := ReadState(filepath.Join(data, "snapshot.json")); state != nil || err != nil {
		t.Errorf("ReadState of a missing file = %v, %v; want nil, nil", state, err)
	}
}

// Python opened a state file as strict UTF-8, so a byte that is not UTF-8 made it "not valid JSON", exit 1, where Go's
// decoder would read the byte as U+FFFD. Python named the byte and its position as Go does here.
func TestAStateFileThatIsNotUTF8IsNotValidJSON(t *testing.T) {
	path := filepath.Join(t.TempDir(), "findings.json")
	if err := os.WriteFile(path, []byte("{\"schema\": 3, \"x\": \"\xff\"}"), 0o600); err != nil {
		t.Fatal(err)
	}

	state, err := ReadState(path)

	var dataErr *DataError
	want := "bloodhounds: " + path + " is not valid JSON: cannot decode byte 0xff in position 20 as UTF-8"
	if state != nil || !errors.As(err, &dataErr) || err.Error() != want {
		t.Errorf("ReadState = %v, %v; want a *DataError %q", state, err, want)
	}
}

func TestAPathUnderHomeIsWrittenWithATilde(t *testing.T) {
	cases := []struct{ path, home, want string }{
		{"/Users/alice/data/report.md", "/Users/alice", "~/data/report.md"},
		{"/Users/alice/data/report.md", "/Users/alice/", "~/data/report.md"},
		{"/Users/alicia/data/report.md", "/Users/alice", "/Users/alicia/data/report.md"},
		{"/data/report.md", "/", "/data/report.md"},
	}
	for _, c := range cases {
		if got := HomeRelative(c.path, c.home); got != c.want {
			t.Errorf("HomeRelative(%q, %q) = %q, want %q", c.path, c.home, got, c.want)
		}
	}
}
