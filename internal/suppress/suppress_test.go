// ABOUTME: Tests reading suppressions.json: no file means no rules, and a bad entry stops the reader with an error that
// ABOUTME: names the file and the first bad entry in the file's order.
package suppress

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"claude-bloodhounds/internal/store"
)

func TestNoSuppressionsFileMeansNoRules(t *testing.T) {
	rules, err := Load(t.TempDir())
	if err != nil || !reflect.DeepEqual(rules, map[string]Rule{}) {
		t.Errorf("Load = %v, %v; want no rules, nil", rules, err)
	}
}

func TestRulesAreReadByFingerprint(t *testing.T) {
	data := t.TempDir()
	text := `{"sharing:remote_login": {"reason": "I use ssh", "until": "2026-12-20T09:00:00Z"}}`
	if err := os.WriteFile(filepath.Join(data, "suppressions.json"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}

	rules, err := Load(data)

	want := map[string]Rule{"sharing:remote_login": {Reason: "I use ssh", Until: "2026-12-20T09:00:00Z"}}
	if err != nil || !reflect.DeepEqual(rules, want) {
		t.Errorf("Load = %v, %v; want %v, nil", rules, err, want)
	}
}

func TestTheFirstBadEntryInTheFilesOrderIsNamed(t *testing.T) {
	cases := []struct{ text, want string }{
		{`{"b": {"reason": "ok", "until": "2026-12-20T09:00:00Z"}, "a": {"reason": 1, "until": "2026-12-20T09:00:00Z"}, "c": {}}`,
			"has a bad entry for a: reason is not text"},
		{`{"z": {"reason": "ok"}, "a": {}}`, "has a bad entry for z: it has no until"},
		{`{"z": {"reason": "ok", "until": "next week"}}`,
			`has a bad entry for z: until "next week" is not a time of the form 2026-11-20T09:00:00Z`},
		{`{"z": ["ok"]}`, "has a bad entry for z: it is not an object"},
		{`["z"]`, "must hold an object of fingerprint: {reason, until}"},
	}
	for _, c := range cases {
		data := t.TempDir()
		path := filepath.Join(data, "suppressions.json")
		if err := os.WriteFile(path, []byte(c.text), 0o600); err != nil {
			t.Fatal(err)
		}

		_, err := Load(data)

		var dataErr *store.DataError
		want := "bloodhounds: " + path + " " + c.want
		if !errors.As(err, &dataErr) || err.Error() != want {
			t.Errorf("Load(%s) error = %v, want a *store.DataError %q", c.text, err, want)
		}
	}
}
