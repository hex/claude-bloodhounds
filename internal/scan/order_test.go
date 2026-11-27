// ABOUTME: Tests the order a scan reads and writes in: the last scan's files stay whole until the analysis ends, and
// ABOUTME: findings.json, which the mod watches, is written last. Also pins the environment every command runs with.

//go:build darwin

package scan

import (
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
	} {
		environment := c.mac.Environment(args.name, args.args)
		for _, setting := range []string{"HOMEBREW_NO_AUTO_UPDATE=1", "HOMEBREW_NO_ENV_HINTS=1", "HOMEBREW_NO_ANALYTICS=1"} {
			if !slices.Contains(environment, setting) {
				t.Errorf("%s %s ran without %s: its HOMEBREW_* variables are %q", args.name, args.args, setting, environment)
			}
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
