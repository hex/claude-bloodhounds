// ABOUTME: Tests the order a scan works in: a findings file it cannot read stops it before it collects, and the last scan's
// ABOUTME: files stay whole until snapshot.json, report.md and findings.json follow in turn. Also pins commands' environment.

//go:build darwin

package scan

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"claude-bloodhounds/internal/fakemac"
	"claude-bloodhounds/internal/store"
)

// heldKEV is a transport whose KEV request waits until the test releases it; every request then fails, as a feed server
// that is down does.
type heldKEV struct {
	kev      string
	reached  chan struct{}
	released chan struct{}
}

func (h heldKEV) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.String() == h.kev {
		close(h.reached)
		<-h.released
	}
	return nil, errors.New("connection refused")
}

func TestTheDataFolderKeepsThePreviousScanUntilTheAnalysisEnds(t *testing.T) {
	t.Parallel()
	c := newScanCase(t)
	c.scan(now)
	names := []string{"snapshot.json", "report.md", "findings.json"}
	before := map[string]string{}
	for _, name := range names {
		before[name] = c.read(name)
	}
	held := heldKEV{kev: c.feeds.KEV, reached: make(chan struct{}), released: make(chan struct{})}
	c.feeds.Client = &http.Client{Transport: held}
	c.mac.Respond("launchctl", "print system/com.openssh.sshd", fakemac.Response{Out: "system/com.openssh.sshd = {\n}\n"})
	done := make(chan error, 1)

	go func() {
		_, err := Run(c.data, c.mac.Sources, now.Add(time.Hour), c.feeds)
		done <- err
	}()
	select {
	case <-held.reached:
	case err := <-done:
		t.Fatalf("the scan ended before it fetched the KEV catalog: %v", err)
	}
	for _, name := range names {
		if got := c.read(name); got != before[name] {
			t.Errorf("%s changed while the scan fetched the KEV catalog:\n%s\nwas\n%s", name, got, before[name])
		}
	}
	close(held.released)
	if err := <-done; err != nil {
		t.Fatalf("scan: %v", err)
	}

	modified := map[string]time.Time{}
	for _, name := range names {
		if c.read(name) == before[name] {
			t.Errorf("%s is the previous scan's after the scan ended", name)
		}
		info, err := os.Stat(filepath.Join(c.data, name))
		if err != nil {
			t.Fatal(err)
		}
		modified[name] = info.ModTime()
	}
	for _, name := range names[:2] {
		if modified["findings.json"].Before(modified[name]) {
			t.Errorf("findings.json was modified at %v, before %s at %v", modified["findings.json"], name, modified[name])
		}
	}
	if modified["report.md"].Before(modified["snapshot.json"]) {
		t.Errorf("report.md was modified at %v, before snapshot.json at %v", modified["report.md"], modified["snapshot.json"])
	}
}

func TestEveryCommandRunsWithHomebrewsUpdatesHintsAndAnalyticsOff(t *testing.T) {
	for _, name := range []string{"HOMEBREW_NO_AUTO_UPDATE", "HOMEBREW_NO_ENV_HINTS", "HOMEBREW_NO_ANALYTICS"} {
		t.Setenv(name, "0")
	}
	c := newScanCase(t)

	c.scan(now)

	for _, args := range []struct{ name, args string }{
		{"sw_vers", c.mac.ArgsOf("sw_vers")},
		{"launchctl", "print system/com.apple.smbd"},
		{"brew", "vulns --json"},
	} {
		environment := c.mac.Environment(args.name, args.args)
		for _, setting := range []string{"HOMEBREW_NO_AUTO_UPDATE=1", "HOMEBREW_NO_ENV_HINTS=1", "HOMEBREW_NO_ANALYTICS=1"} {
			if !slices.Contains(environment, setting) {
				t.Errorf("%s %s ran without %s: its HOMEBREW_* variables are %q", args.name, args.args, setting, environment)
			}
		}
	}
}

// The scan half of tests/test_status.py's test_a_findings_file_of_another_schema_is_refused_by_every_reader.
func TestAFindingsFileOfAnotherSchemaIsRefusedAndTheSnapshotKept(t *testing.T) {
	t.Parallel()
	c := newScanCase(t)
	c.scan(now)
	path := filepath.Join(c.data, "findings.json")
	var earlier map[string]any
	if err := json.Unmarshal([]byte(c.read("findings.json")), &earlier); err != nil {
		t.Fatal(err)
	}
	earlier["schema"] = 1
	text, err := json.Marshal(earlier)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, text, 0o600); err != nil {
		t.Fatal(err)
	}
	snapshotBefore, err := os.Stat(filepath.Join(c.data, "snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}

	_, err = Run(c.data, c.mac.Sources, now.Add(time.Hour), c.feeds)

	var dataErr *store.DataError
	want := "bloodhounds: " + path + " is not a schema 3 file, the only kind this version of claude-bloodhounds reads. " +
		"Delete it and scan again."
	if !errors.As(err, &dataErr) || err.Error() != want {
		t.Errorf("Run error = %v, want a *store.DataError %q", err, want)
	}
	snapshotAfter, err := os.Stat(filepath.Join(c.data, "snapshot.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !snapshotAfter.ModTime().Equal(snapshotBefore.ModTime()) {
		t.Errorf("snapshot.json was modified at %v, after the refused scan; it was %v", snapshotAfter.ModTime(), snapshotBefore.ModTime())
	}
}

// analyze.py reads previous["snapshot_taken_at"] and each old finding's "status" with a subscript, so a file without
// them fails with a KeyError and exit 1; this scan refuses such a file before it collects.
func TestAFindingsFileWithoutAFieldTheAnalysisReadsStopsTheScanBeforeCollecting(t *testing.T) {
	t.Parallel()
	cases := []struct{ text, want string }{
		{`{"schema": 3, "findings": []}`, " has no snapshot_taken_at"},
		{`{"schema": 3, "snapshot_taken_at": "2026-11-19T09:00:00Z", "findings": [{"fingerprint": "sharing:remote_login", ` +
			`"kind": "sharing", "source": "sharing.remote_login", "severity": "high"}]}`,
			" holds the finding sharing:remote_login with no status"},
		{`{"schema": 3, "snapshot_taken_at": "2026-11-19T09:00:00Z", "findings": [{"fingerprint": ` +
			`"zero-wire:CVE-2026-140001:node", "kind": "zero-wire", "source": "zero-wire", "severity": "high", "status": "new"}]}`,
			" holds the Zero Wire finding zero-wire:CVE-2026-140001:node with no formula"},
		{`{"schema": 3, "snapshot_taken_at": "2026-11-19T09:00:00Z", "findings": [{"fingerprint": ` +
			`"zero-wire:CVE-2026-140001:node", "kind": "sharing", "source": "zero-wire", "severity": "high", "formula": null, ` +
			`"status": "new"}]}`, ` holds the finding zero-wire:CVE-2026-140001:node of kind "sharing", not zero-wire`},
		{`{"schema": 3, "snapshot_taken_at": "2026-11-19T09:00:00Z", "findings": [{"fingerprint": ` +
			`"zero-wire:CVE-2026-140001:node", "kind": "zero-wire", "source": "zero-wire", "severity": "high", "cves": [], ` +
			`"formula": {"name": "node", "version": "26.12.0", "fixed_versions": ["26.12.1"], "upgrade_to": null, ` +
			`"upgrade": null}, "status": "new"}]}`,
			" holds the Zero Wire finding zero-wire:CVE-2026-140001:node with 0 ids in cves, not one CVE id"},
		{`{"schema": 3, "snapshot_taken_at": "2026-11-19T09:00:00Z", "findings": [{"fingerprint": ` +
			`"zero-wire:CVE-2026-140001:node", "kind": "zero-wire", "source": "zero-wire", "severity": "high", ` +
			`"cves": ["CVE-2026-140001", "CVE-2026-140002"], "formula": {"name": "node", "version": "26.12.0", ` +
			`"fixed_versions": ["26.12.1"], "upgrade_to": null, "upgrade": null}, "status": "new"}]}`,
			" holds the Zero Wire finding zero-wire:CVE-2026-140001:node with 2 ids in cves, not one CVE id"},
		{`{"schema": 3, "snapshot_taken_at": "2026-11-19T09:00:00Z", "findings": [{"fingerprint": ` +
			`"zero-wire:CVE-2026-140001:node", "kind": "zero-wire", "source": "zero-wire", "severity": "high", ` +
			`"cves": [""], "formula": {"name": "node", "version": "26.12.0", ` +
			`"fixed_versions": ["26.12.1"], "upgrade_to": null, "upgrade": null}, "status": "new"}]}`,
			` holds the Zero Wire finding zero-wire:CVE-2026-140001:node with cves [""], not the CVE id its fingerprint names`},
		{`{"schema": 3, "snapshot_taken_at": "2026-11-19T09:00:00Z", "findings": [{"fingerprint": ` +
			`"zero-wire:CVE-2026-140001:node", "kind": "zero-wire", "source": "zero-wire", "severity": "high", ` +
			`"cves": ["CVE-2026-999999"], "formula": {"name": "node", "version": "26.12.0", ` +
			`"fixed_versions": ["26.12.1"], "upgrade_to": null, "upgrade": null}, "status": "new"}]}`,
			` holds the Zero Wire finding zero-wire:CVE-2026-140001:node with cves ["CVE-2026-999999"], not the CVE id its fingerprint names`},
	}
	for _, c := range cases {
		s := newScanCase(t)
		path := filepath.Join(s.data, "findings.json")
		if err := os.WriteFile(path, []byte(c.text), 0o600); err != nil {
			t.Fatal(err)
		}

		_, err := Run(s.data, s.mac.Sources, now, s.feeds)

		var dataErr *store.DataError
		want := "bloodhounds: " + path + c.want
		if !errors.As(err, &dataErr) || err.Error() != want {
			t.Errorf("Run error = %v, want a *store.DataError %q", err, want)
		}
		if calls := s.mac.Calls(); calls != nil {
			t.Errorf("the fake Mac ran %q", calls)
		}
	}
}

func TestAFindingsFileWithAFindingOfUnknownSeverityStopsTheScanBeforeCollecting(t *testing.T) {
	t.Parallel()
	c := newScanCase(t)
	path := filepath.Join(c.data, "findings.json")
	text := `{"schema": 3, "snapshot_taken_at": "2026-11-19T09:00:00Z", "findings": [{"fingerprint": "sharing:remote_login", ` +
		`"kind": "sharing", "source": "sharing.remote_login", "severity": "severe", "status": "new"}]}`
	if err := os.WriteFile(path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}

	_, err := Run(c.data, c.mac.Sources, now, c.feeds)

	var dataErr *store.DataError
	want := "bloodhounds: " + path + ` holds the finding sharing:remote_login of unknown severity "severe"`
	if !errors.As(err, &dataErr) || err.Error() != want {
		t.Errorf("Run error = %v, want a *store.DataError %q", err, want)
	}
	if calls := c.mac.Calls(); calls != nil {
		t.Errorf("the fake Mac ran %q", calls)
	}
}
