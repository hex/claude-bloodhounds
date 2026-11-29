// ABOUTME: Tests reading suppressions.json, where a bad entry stops the reader naming the file and the first bad entry,
// ABOUTME: and Add's refusal of a findings.json whose fingerprints it cannot read.
package suppress

import (
	"errors"
	"math/big"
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

// Python read suppressions.json as strict UTF-8 and refused a byte that is not, as "not valid JSON". It read a \u escape
// of half a UTF-16 surrogate pair and wrote it back; Go's decoder would read it as U+FFFD, so Load refuses it instead.
// A whole pair, and an escaped backslash before "ud800", are read.
func TestASuppressionsFileThatIsNotUTF8OrHoldsHalfASurrogatePairIsRefused(t *testing.T) {
	cases := []struct{ text, want string }{
		{"{\"z\": {\"reason\": \"a\xffb\", \"until\": \"2026-12-20T09:00:00Z\"}}",
			"is not valid JSON: cannot decode byte 0xff in position 19 as UTF-8"},
		{`{"z": {"reason": "a\ud800b", "until": "2026-12-20T09:00:00Z"}}`,
			`holds \ud800 at position 19, half of a UTF-16 surrogate pair, which claude-bloodhounds cannot keep`},
		{`{"z": {"reason": "\ud83d\ud83d\ude00", "until": "2026-12-20T09:00:00Z"}}`,
			`holds \ud83d at position 18, half of a UTF-16 surrogate pair, which claude-bloodhounds cannot keep`},
		{`{"z\uDC00": {"reason": "ok", "until": "2026-12-20T09:00:00Z"}}`,
			`holds \uDC00 at position 3, half of a UTF-16 surrogate pair, which claude-bloodhounds cannot keep`},
	}
	for _, c := range cases {
		data := t.TempDir()
		path := filepath.Join(data, "suppressions.json")
		if err := os.WriteFile(path, []byte(c.text), 0o600); err != nil {
			t.Fatal(err)
		}

		rules, err := Load(data)

		var dataErr *store.DataError
		want := "bloodhounds: " + path + " " + c.want
		if rules != nil || !errors.As(err, &dataErr) || err.Error() != want {
			t.Errorf("Load(%q) = %v, %v; want a *store.DataError %q", c.text, rules, err, want)
		}
	}
	data := t.TempDir()
	text := `{"z": {"reason": "\ud83d\ude00 \\ud800", "until": "2026-12-20T09:00:00Z"}}`
	if err := os.WriteFile(filepath.Join(data, "suppressions.json"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	rules, err := Load(data)
	want := map[string]Rule{"z": {Reason: "\U0001F600 \\ud800", Until: "2026-12-20T09:00:00Z"}}
	if err != nil || !reflect.DeepEqual(rules, want) {
		t.Errorf("Load(%s) = %v, %v; want %v, nil", text, rules, err, want)
	}
}

// lastScanIn writes findings.json holding the fingerprints given into a new data folder, and returns the folder.
func lastScanIn(t *testing.T, fingerprints string) string {
	t.Helper()
	data := t.TempDir()
	text := `{"schema": 3, "findings": [{"fingerprint": ` + fingerprints + `}]}`
	if err := os.WriteFile(filepath.Join(data, "findings.json"), []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return data
}

var addTime = time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)

// A rule may hide its finding for one day at the least.
func TestADayIsTheShortestSuppression(t *testing.T) {
	until, err := Add(lastScanIn(t, `"sharing:remote_login"`), "sharing:remote_login", "accepted", big.NewInt(1), addTime)

	if want := "2026-11-21T09:00:00Z"; until != want || err != nil {
		t.Errorf("Add for 1 day = %q, %v; want %q, nil", until, err, want)
	}
}

// Python's repr puts printable ASCII without a quote or a backslash in single quotes, as Go does. It wrote \x7f escaped
// in single quotes and kept a printable letter beyond ASCII; Go writes both in strconv.Quote's double quotes.
func TestAnUnknownFingerprintIsNamedInQuotes(t *testing.T) {
	data := lastScanIn(t, `"sharing:remote_login"`)
	cases := []struct{ fingerprint, quoted string }{
		{"a~b", "'a~b'"},
		{"a\x7fb", `"a\x7fb"`},
		{"posture:\u00e9", "\"posture:\u00e9\""},
	}
	for _, c := range cases {
		_, err := Add(data, c.fingerprint, "accepted", big.NewInt(2), addTime)

		var usageErr *store.UsageError
		want := "bloodhounds: the last scan has no finding " + c.quoted + "; copy the fingerprint from report.md"
		if !errors.As(err, &usageErr) || err.Error() != want {
			t.Errorf("Add of the fingerprint %q = %v, want a *store.UsageError %q", c.fingerprint, err, want)
		}
	}
}

// suppress.py reads {f["fingerprint"] for f in findings["findings"]}: findings that are not a list, or a finding that is
// not an object with a fingerprint, ended it in a traceback, where Add refuses the file in one line. A fingerprint
// that is a number names no finding, as in Python.
func TestAddRefusesFindingsWhoseFingerprintsItCannotRead(t *testing.T) {
	cases := []struct{ findings, want string }{
		{`{"schema": 3}`, "holds no list of findings"},
		{`{"schema": 3, "findings": {"fingerprint": "sharing:remote_login"}}`, "holds no list of findings"},
		{`{"schema": 3, "findings": [{"title": "Remote Login (ssh) is on"}]}`, "has no findings[0].fingerprint"},
		{`{"schema": 3, "findings": [{"fingerprint": "a"}, "sharing:remote_login"]}`, "has no findings[1].fingerprint"},
		{`{"schema": 3, "findings": [{"fingerprint": ["sharing:remote_login"]}]}`,
			"has findings[0].fingerprint that is a list or an object"},
	}
	for _, c := range cases {
		data := t.TempDir()
		path := filepath.Join(data, "findings.json")
		if err := os.WriteFile(path, []byte(c.findings), 0o600); err != nil {
			t.Fatal(err)
		}

		until, err := Add(data, "sharing:remote_login", "accepted", big.NewInt(2), time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC))

		var dataErr *store.DataError
		want := "bloodhounds: " + path + " " + c.want
		if until != "" || !errors.As(err, &dataErr) || err.Error() != want {
			t.Errorf("Add with %s = %q, %v; want a *store.DataError %q", c.findings, until, err, want)
		}
	}
	data := t.TempDir()
	if err := os.WriteFile(filepath.Join(data, "findings.json"), []byte(`{"schema": 3, "findings": [{"fingerprint": 5}]}`),
		0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Add(data, "5", "accepted", big.NewInt(2), time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC))
	var usageErr *store.UsageError
	want := "bloodhounds: the last scan has no finding '5'; copy the fingerprint from report.md"
	if !errors.As(err, &usageErr) || err.Error() != want {
		t.Errorf("Add of the fingerprint 5 = %v, want a *store.UsageError %q", err, want)
	}
}
