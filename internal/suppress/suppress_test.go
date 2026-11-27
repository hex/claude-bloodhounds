// ABOUTME: Tests reading suppressions.json: no file means no rules, an until reads as strptime reads it, and a bad entry
// ABOUTME: stops the reader with an error that names the file and the first bad entry in the file's order.
package suppress

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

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

// Python's strptime takes a field without its leading zero, a day after a space, and T and Z in either case
// (_strptime.py of Python 3.9, which the plugin runs). The rule keeps the text as written.
func TestAnUntilIsReadAsStrptimeReadsIt(t *testing.T) {
	cases := []struct {
		until string
		ends  time.Time
	}{
		{"2026-1-5T9:0:0Z", time.Date(2026, 1, 5, 9, 0, 0, 0, time.UTC)},
		{"2026-11- 5t09:07:03z", time.Date(2026, 11, 5, 9, 7, 3, 0, time.UTC)},
		{"2028-02-29T23:59:59Z", time.Date(2028, 2, 29, 23, 59, 59, 0, time.UTC)},
	}
	for _, c := range cases {
		data := t.TempDir()
		text := `{"z": {"reason": "ok", "until": "` + c.until + `"}}`
		if err := os.WriteFile(filepath.Join(data, "suppressions.json"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}

		rules, err := Load(data)

		if err != nil || rules["z"].Until != c.until || !rules["z"].Ends().Equal(c.ends) {
			t.Errorf("Load(%s) = %+v, %v; want until %q ending at %v", text, rules, err, c.until, c.ends)
		}
	}
}

func TestTheFirstBadEntryInTheFilesOrderIsNamed(t *testing.T) {
	cases := []struct{ text, want string }{
		{`{"b": {"reason": "ok", "until": "2026-12-20T09:00:00Z"}, "a": {"reason": 1, "until": "2026-12-20T09:00:00Z"}, "c": {}}`,
			"has a bad entry for a: reason is not text"},
		{`{"z": {"reason": "ok"}, "a": {}}`, "has a bad entry for z: it has no until"},
		{`{"z": {"reason": "ok", "until": "next week"}}`,
			`has a bad entry for z: until "next week" is not a time of the form 2026-11-20T09:00:00Z`},
		// strptime's fields pass, then datetime refuses the day, the second and the year.
		{`{"z": {"reason": "ok", "until": "2026-02-30T09:00:00Z"}}`,
			`has a bad entry for z: until "2026-02-30T09:00:00Z" is not a time of the form 2026-11-20T09:00:00Z`},
		{`{"z": {"reason": "ok", "until": "2026-11-20T09:00:60Z"}}`,
			`has a bad entry for z: until "2026-11-20T09:00:60Z" is not a time of the form 2026-11-20T09:00:00Z`},
		{`{"z": {"reason": "ok", "until": "0000-11-20T09:00:00Z"}}`,
			`has a bad entry for z: until "0000-11-20T09:00:00Z" is not a time of the form 2026-11-20T09:00:00Z`},
		{`{"z": {"reason": "ok", "until": "2026-11-20T24:00:00Z"}}`,
			`has a bad entry for z: until "2026-11-20T24:00:00Z" is not a time of the form 2026-11-20T09:00:00Z`},
		{`{"z": {"reason": "ok", "until": "2026-11-20T09:00:00Z "}}`,
			`has a bad entry for z: until "2026-11-20T09:00:00Z " is not a time of the form 2026-11-20T09:00:00Z`},
		{`{"z": {"reason": "ok", "until": "2026-11-20 09:00:00Z"}}`,
			`has a bad entry for z: until "2026-11-20 09:00:00Z" is not a time of the form 2026-11-20T09:00:00Z`},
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
