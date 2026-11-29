// ABOUTME: Tests the suppress command through run (tests/test_diff.py, test_status.py): a rule that hides a finding until it
// ABOUTME: expires, the refusals, arguments read as argparse read them, and the suppress lock two commands wait on.

//go:build darwin

package main

import (
	"bytes"
	"encoding/json"
	"math/big"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"claude-bloodhounds/internal/analyze"
	"claude-bloodhounds/internal/fakemac"
	"claude-bloodhounds/internal/scan"
)

const sshLoaded = "system/com.openssh.sshd = {\n}\n"

// scanned scans the fake Mac at the moment given into a data folder under a new root, with the feeds down, and returns
// the data folder and the environment the commands read: that data folder, and a home folder beside it.
func scanned(t *testing.T, mac *fakemac.Mac, at time.Time) (string, map[string]string) {
	t.Helper()
	root := t.TempDir()
	data := filepath.Join(root, "data")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := scan.Run(data, mac.Sources, at, downFeeds()); err != nil {
		t.Fatalf("scan at %s: %v", at, err)
	}
	return data, map[string]string{"PATH": "/usr/bin:/bin", "BLOODHOUNDS_DATA_DIR": data, "HOME": filepath.Join(root, "home")}
}

func statusOf(t *testing.T, doc analyze.Doc, fingerprint string) string {
	t.Helper()
	for _, item := range doc.Findings {
		if item.Fingerprint == fingerprint {
			return item.Status
		}
	}
	t.Fatalf("the scan has no finding %s", fingerprint)
	return ""
}

// rules is suppressions.json parsed as Python's json.load parses it, numbers kept as their text.
func rules(t *testing.T, data string) map[string]any {
	t.Helper()
	text, err := os.ReadFile(filepath.Join(data, "suppressions.json"))
	if err != nil {
		t.Fatal(err)
	}
	decoder := json.NewDecoder(bytes.NewReader(text))
	decoder.UseNumber()
	var parsed map[string]any
	if err := decoder.Decode(&parsed); err != nil {
		t.Fatal(err)
	}
	return parsed
}

func TestASuppressedFindingIsNotNewUntilTheSuppressionExpires(t *testing.T) {
	mac := fakemac.New(t)
	mac.Respond("launchctl", "print system/com.openssh.sshd", fakemac.Response{Out: sshLoaded})
	data, env := scanned(t, mac, scanTime)
	var stdout, stderr bytes.Buffer

	code := suppressCommand([]string{"sharing:remote_login", "--reason", "used for backups", "--days", "2"}, env, &stdout,
		&stderr, scanTime)

	if code != 0 || stderr.String() != "" {
		t.Fatalf("suppress = %d, stderr %q; want 0, \"\"", code, stderr.String())
	}
	if want := "bloodhounds: sharing:remote_login suppressed until 2026-11-22T09:00:00Z.\n"; stdout.String() != want {
		t.Errorf("suppress printed %q, want %q", stdout.String(), want)
	}
	want := map[string]any{"sharing:remote_login": map[string]any{"reason": "used for backups", "until": "2026-11-22T09:00:00Z"}}
	if got := rules(t, data); !reflect.DeepEqual(got, want) {
		t.Errorf("suppressions.json = %v, want %v", got, want)
	}

	runScan := func(at time.Time) analyze.Doc {
		t.Helper()
		doc, err := scan.Run(data, mac.Sources, at, downFeeds())
		if err != nil {
			t.Fatalf("scan at %s: %v", at, err)
		}
		return doc
	}
	expiry := time.Date(2026, 11, 22, 9, 0, 0, 0, time.UTC)
	mac.Respond("launchctl", "print system/com.openssh.sshd", fakemac.Response{Code: 113})
	runScan(scanTime.Add(time.Hour))
	mac.Respond("launchctl", "print system/com.openssh.sshd", fakemac.Response{Out: sshLoaded})
	during := runScan(scanTime.Add(2 * time.Hour))
	report, err := os.ReadFile(filepath.Join(data, "report.md"))
	if err != nil {
		t.Fatal(err)
	}
	after := runScan(expiry.Add(time.Second))
	later := runScan(expiry.Add(time.Hour))

	if got := statusOf(t, during, "sharing:remote_login"); got != "suppressed" {
		t.Errorf("status during the suppression = %s, want suppressed", got)
	}
	section := "## Suppressed\n\n#### Remote Login (ssh) is on\n\n- Fingerprint: `sharing:remote_login`\n" +
		"- Status: suppressed until 2026-11-22T09:00:00Z (used for backups)\n"
	if !strings.Contains(string(report), section) {
		t.Errorf("report.md during the suppression has no section %q:\n%s", section, report)
	}
	// The finding is medium here, as the firewall is on; a suppressed finding counts in no severity.
	if counts := during.Counts; counts.New != 0 || counts.Suppressed != 1 || counts.High != 0 || counts.Medium != 0 {
		t.Errorf("counts during the suppression = %+v, want new 0, suppressed 1, high 0, medium 0", counts)
	}
	if got := statusOf(t, after, "sharing:remote_login"); got != "new" {
		t.Errorf("status a second after it expired = %s, want new", got)
	}
	if got := statusOf(t, later, "sharing:remote_login"); got != "unchanged" {
		t.Errorf("status an hour after it expired = %s, want unchanged", got)
	}
}

func TestSuppressingAnUnknownFingerprintFails(t *testing.T) {
	data, env := scanned(t, fakemac.New(t), scanTime)
	var stdout, stderr bytes.Buffer

	code := suppressCommand([]string{"sharing:nothing", "--reason", "typo", "--days", "2"}, env, &stdout, &stderr, scanTime)

	want := "bloodhounds: the last scan has no finding 'sharing:nothing'; copy the fingerprint from report.md\n"
	if code != 2 || stdout.String() != "" || stderr.String() != want {
		t.Errorf("suppress = %d, stdout %q, stderr %q; want 2, \"\", %q", code, stdout.String(), stderr.String(), want)
	}
	if _, err := os.Stat(filepath.Join(data, "suppressions.json")); !os.IsNotExist(err) {
		t.Errorf("suppressions.json after a refused suppress: %v, want none", err)
	}
}

// suppress.py checks the fingerprint, then the reason, then the days. Python's repr puts a fingerprint with a quote in
// double quotes, as strconv.Quote does for this one.
func TestSuppressRefusesAnEmptyReasonAndDaysOutside1To365(t *testing.T) {
	mac := fakemac.New(t)
	mac.Respond("launchctl", "print system/com.openssh.sshd", fakemac.Response{Out: sshLoaded})
	data, env := scanned(t, mac, scanTime)
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"it's", "--reason", " ", "--days", "0"},
			"bloodhounds: the last scan has no finding \"it's\"; copy the fingerprint from report.md\n"},
		{[]string{"sharing:remote_login", "--reason", " \u3000\n", "--days", "0"}, "bloodhounds: --reason must say why\n"},
		{[]string{"sharing:remote_login", "--reason", "ok", "--days", "0"}, "bloodhounds: --days must be between 1 and 365\n"},
		{[]string{"sharing:remote_login", "--reason", "ok", "--days", "366"}, "bloodhounds: --days must be between 1 and 365\n"},
		{[]string{"sharing:remote_login", "--reason", "ok", "--days", "-1"}, "bloodhounds: --days must be between 1 and 365\n"},
		{[]string{"sharing:remote_login", "--reason", "ok", "--days", "18446744073709551617"},
			"bloodhounds: --days must be between 1 and 365\n"},
	}
	for _, c := range cases {
		var stdout, stderr bytes.Buffer

		code := suppressCommand(c.args, env, &stdout, &stderr, scanTime)

		if code != 2 || stdout.String() != "" || stderr.String() != c.want {
			t.Errorf("suppress %q = %d, stdout %q, stderr %q; want 2, \"\", %q", c.args, code, stdout.String(), stderr.String(), c.want)
		}
	}
	if _, err := os.Stat(filepath.Join(data, "suppressions.json")); !os.IsNotExist(err) {
		t.Errorf("suppressions.json after refused suppressions: %v, want none", err)
	}
}

// suppress.py writes back the rules it loaded, so an entry's other fields stay as the file held them, a large integer
// whole, and the reason is written stripped.
func TestSuppressKeepsTheOtherRulesAsTheFileHeldThem(t *testing.T) {
	mac := fakemac.New(t)
	mac.Respond("launchctl", "print system/com.openssh.sshd", fakemac.Response{Out: sshLoaded})
	data, env := scanned(t, mac, scanTime)
	held := `{"posture:firewall:off": {"reason": "lab Mac", "until": "2026-1-5T9:0:0Z", "ticket": 12345678901234567890123}}`
	if err := os.WriteFile(filepath.Join(data, "suppressions.json"), []byte(held), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer

	code := suppressCommand([]string{"sharing:remote_login", "--reason", "  backups\n", "--days", "365"}, env, &stdout, &stderr,
		scanTime)

	if code != 0 || stderr.String() != "" {
		t.Fatalf("suppress = %d, stderr %q; want 0, \"\"", code, stderr.String())
	}
	want := map[string]any{
		"posture:firewall:off": map[string]any{"reason": "lab Mac", "until": "2026-1-5T9:0:0Z",
			"ticket": json.Number("12345678901234567890123")},
		"sharing:remote_login": map[string]any{"reason": "backups", "until": "2027-11-20T09:00:00Z"},
	}
	if got := rules(t, data); !reflect.DeepEqual(got, want) {
		t.Errorf("suppressions.json = %v, want %v", got, want)
	}
}

// The results are argparse's, read from Lib/argparse.py of Python 3.9, for cli.py's parser: a positional fingerprint and
// the options --reason and --days, each taking one value, with abbreviations allowed. An option's value never follows
// "--" (_get_nargs_pattern drops "-" from an option's pattern); the fingerprint may. An option's value given as "=--"
// argparse drops (_get_values), leaving a list that suppress.py fails on with a traceback; Go refuses it.
func TestSuppressReadsItsArgumentsAsArgparseDid(t *testing.T) {
	read := []struct {
		args                []string
		fingerprint, reason string
		days                string
	}{
		{[]string{"fp", "--reason", "r", "--days", "2"}, "fp", "r", "2"},
		{[]string{"--reason=r", "--days=2", "fp"}, "fp", "r", "2"},
		{[]string{"--r", "r", "--d", "2", "fp"}, "fp", "r", "2"},
		{[]string{"--rea=r", "fp", "--days", " 2\n"}, "fp", "r", "2"},
		{[]string{"fp", "--reason", "a", "--reason", "b", "--days", "1_0"}, "fp", "b", "10"},
		{[]string{"--reason", "-x y", "--days", "-1", "fp"}, "fp", "-x y", "-1"},
		{[]string{"--reason", "r", "--days", "\u0663", "--", "-fp"}, "-fp", "r", "3"},
		{[]string{"--reason=", "--days", "+7", "-"}, "-", "", "7"},
		{[]string{"fp", "--reason", "-.5", "--days", "2"}, "fp", "-.5", "2"},
		{[]string{"--reason", "-5\n", "--days", "2", "fp"}, "fp", "-5\n", "2"},
	}
	for _, c := range read {
		fingerprint, reason, days, err := parseSuppress(c.args)
		want, _ := new(big.Int).SetString(c.days, 10)
		if err != nil || fingerprint != c.fingerprint || reason != c.reason || days.Cmp(want) != 0 {
			t.Errorf("parseSuppress(%q) = %q, %q, %v, %v; want %q, %q, %s", c.args, fingerprint, reason, days, err,
				c.fingerprint, c.reason, c.days)
		}
	}
	refused := [][]string{
		{}, {"fp"}, {"fp", "--reason", "r"}, {"fp", "--reason", "r", "--days", "two"},
		{"fp", "--reason", "r", "--days", "1.5"}, {"fp", "fp2", "--reason", "r", "--days", "2"},
		{"-x", "--reason", "r", "--days", "2"}, {"fp", "--reason", "--days", "2"}, {"fp", "--=r", "--days", "2"},
		{"fp", "--reason", "r", "--days", "2", "--verbose"}, {"fp", "--reason", "r", "--days", "2", "-v"},
		{"--reason", "r", "--days", "2", "--", "fp", "more"}, {"fp", "--days", "3", "--reason", "--", "r"},
		{"fp", "--reason=--", "--days", "2"}, {"fp", "--rea=--", "--days", "2"}, {"fp", "--reason", "r", "--days=--"},
	}
	for _, args := range refused {
		if fingerprint, reason, days, err := parseSuppress(args); err == nil {
			t.Errorf("parseSuppress(%q) = %q, %q, %v; want an error", args, fingerprint, reason, days)
		}
	}
	var stdout, stderr bytes.Buffer
	if code := run([]string{"suppress", "fp"}, map[string]string{}, &bytes.Buffer{}, &stdout, &stderr); code != 2 ||
		stdout.String() != "" || stderr.String() != usage+"\n" {
		t.Errorf("suppress fp = %d, stdout %q, stderr %q; want 2, \"\", the usage", code, stdout.String(), stderr.String())
	}
}

// hold takes an exclusive flock on path on a descriptor of the test's own and returns the function that lets go of it,
// which also runs when the test ends.
func hold(t *testing.T, path string) func() {
	t.Helper()
	handle, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(handle.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			if err := handle.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	t.Cleanup(release)
	return release
}

// suppressing starts a suppress command through run for the fingerprint, and returns the channel its exit code and
// streams arrive on.
func suppressing(env map[string]string, fingerprint string) chan string {
	done := make(chan string, 1)
	go func() {
		var stdout, stderr bytes.Buffer
		code := run([]string{"suppress", fingerprint, "--reason", "accepted", "--days", "2"}, env, &bytes.Buffer{}, &stdout, &stderr)
		done <- strings.Join([]string{string(rune('0' + code)), stdout.String(), stderr.String()}, "|")
	}()
	return done
}

func TestSuppressWaitsForTheSuppressLock(t *testing.T) {
	mac := fakemac.New(t)
	mac.Respond("launchctl", "print system/com.openssh.sshd", fakemac.Response{Out: sshLoaded})
	data, env := scanned(t, mac, scanTime)
	release := hold(t, filepath.Join(data, "suppressions.lock"))

	done := suppressing(env, "sharing:remote_login")

	select {
	case result := <-done:
		t.Fatalf("suppress returned %q while the test held suppressions.lock", result)
	case <-time.After(time.Second):
	}
	release()
	select {
	case result := <-done:
		if !strings.HasPrefix(result, "0|bloodhounds: sharing:remote_login suppressed until ") || !strings.HasSuffix(result, ".\n|") {
			t.Errorf("suppress = %q, want exit 0 and the line that says until when", result)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("suppress had not returned 10 s after the test let go of suppressions.lock")
	}
	if got := rules(t, data); got["sharing:remote_login"] == nil {
		t.Errorf("suppressions.json = %v, want a rule for sharing:remote_login", got)
	}
}

func TestTwoSuppressCommandsAtOnceKeepBothRules(t *testing.T) {
	mac := fakemac.New(t)
	mac.Respond("launchctl", "print system/com.openssh.sshd", fakemac.Response{Out: sshLoaded})
	mac.RespondFixed("firewall", fakemac.Response{Out: "Firewall is disabled. (State = 0)\n"})
	data, env := scanned(t, mac, scanTime)
	release := hold(t, filepath.Join(data, "suppressions.lock"))

	first, second := suppressing(env, "sharing:remote_login"), suppressing(env, "posture:firewall:off")
	time.Sleep(200 * time.Millisecond)
	release()

	for _, done := range []chan string{first, second} {
		select {
		case result := <-done:
			if !strings.HasPrefix(result, "0|") {
				t.Errorf("suppress = %q, want exit 0", result)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("a suppress had not returned 10 s after the test let go of suppressions.lock")
		}
	}
	got := rules(t, data)
	if len(got) != 2 || got["sharing:remote_login"] == nil || got["posture:firewall:off"] == nil {
		t.Errorf("suppressions.json = %v, want the rules for sharing:remote_login and posture:firewall:off", got)
	}
}
