//go:build banner && darwin

// ABOUTME: Writes the made-up data folder the README banner shows: the real scan, run on the fake Mac the tests use.
// ABOUTME: Run: go test -tags banner ./assets/capture -run TestWriteBannerFixture -args -out DIR (no network, no real Mac data).

package capture

import (
	"errors"
	"flag"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"claude-bloodhounds/internal/fakemac"
	"claude-bloodhounds/internal/feeds"
	"claude-bloodhounds/internal/scan"
	"claude-bloodhounds/internal/snapshot"
	"claude-bloodhounds/internal/store"
)

var out = flag.String("out", "", "absolute path of an empty or missing folder to write the data folder into")

func TestMain(m *testing.M) {
	fakemac.Main(m)
}

// offline answers the EPSS request, which the scan makes whatever its cache holds, with the made-up score, and refuses
// every other request, so the fixture reaches no network.
type offline struct{}

func (offline) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Host != "feeds.example" || request.URL.Path != "/epss" {
		return nil, errors.New("the banner fixture fetches nothing")
	}
	body := `{"status": "OK", "data": [{"cve": "CVE-2099-0002", "epss": "0.940000000", "percentile": "0.999000000"}]}`
	return &http.Response{StatusCode: http.StatusOK, Status: "200 OK", Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
}

// TestWriteBannerFixture scans a made-up Mac: Remote Login on with the firewall off, a pending macOS update, and a
// Homebrew formula whose advisory is in a made-up KEV catalog that also names an app on the Mac. The apps, formulae,
// vendors and CVE ids are invented; the CVE ids use the year 2099 so none can be a real one.
func TestWriteBannerFixture(t *testing.T) {
	if *out == "" || !filepath.IsAbs(*out) {
		t.Fatalf("pass -out /absolute/folder, got %q", *out)
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(*out)
	if err != nil || len(entries) != 0 {
		t.Fatalf("%s must be an empty folder: %d entries, %v", *out, len(entries), err)
	}
	now := time.Now().UTC()
	fetched := now.Add(-time.Hour).Format(snapshot.TimeFormat)
	added := now.Add(-48 * time.Hour).Format("2006-01-02")

	mac := fakemac.New(t)
	mac.AddApp("Pixel Viewer", "com.example.pixelviewer", "5.2.0")
	mac.RespondFixed("firewall", fakemac.Response{Out: "Firewall is disabled. (State = 0)\n"})
	mac.Respond("launchctl", "print system/com.openssh.sshd", fakemac.Response{Out: "system/com.openssh.sshd = {\n}\n"})
	mac.RespondFixed("softwareupdate", fakemac.Response{Err: "Software Update Tool\n\nFinding available software\n" +
		"Software Update found the following new or updated software:\n* Label: macOS 27.0.1-26A200\n" +
		"\tTitle: macOS 27.0.1, Version: 27.0.1, Size: 1000KiB, Recommended: YES, Action: restart, \n"})
	mac.Respond("brew", "list --formula --versions", fakemac.Response{Out: "libpixel 2.4.1\notherlib 2.0.0\n"})
	mac.Respond("brew", "outdated --json=v2 --greedy", fakemac.Response{Out: `{"formulae": [{"name": "libpixel", ` +
		`"installed_versions": ["2.4.1"], "current_version": "2.4.2", "pinned": false}], "casks": []}`})
	advisory := fakemac.Vuln("GHSA-px24-9q2c-0002", "HIGH", "2.4.2")
	advisory["aliases"] = []any{"CVE-2099-0002"}
	advisory["summary"] = "Heap overflow when decoding a crafted image."
	mac.BrewVulns(fakemac.VulnsReport{Findings: []map[string]any{fakemac.Formula("libpixel", "2.4.1", advisory)}})

	writeCache(t, "kev.json", map[string]any{"catalog_version": "2099.01.01", "left_out": []string{}, "fetched_at": fetched,
		"entries": []map[string]string{
			{"cveID": "CVE-2099-0002", "dateAdded": added, "vendorProject": "libpixel", "product": "libpixel",
				"vulnerabilityName": "libpixel Heap Overflow Vulnerability"},
			{"cveID": "CVE-2099-0007", "dateAdded": added, "vendorProject": "Examplecorp", "product": "Pixel Viewer",
				"vulnerabilityName": "Pixel Viewer Remote Code Execution Vulnerability"},
		}})
	writeCache(t, "zero_wire.json", map[string]any{"fetched_at": fetched, "briefings": []map[string]any{{"slug": "example-briefing",
		"title": "An example briefing about nothing on this Mac", "cves": []string{"CVE-2099-0099"}, "tags": []string{"Examplecorp"},
		"last_reviewed": added}}})

	endpoints := feeds.Endpoints{KEV: "https://feeds.example/kev", EPSS: "https://feeds.example/epss",
		ZeroWire: "https://feeds.example/zero-wire", OSV: "https://feeds.example/osv/", Client: &http.Client{Transport: offline{}}}
	if _, err := scan.Run(*out, mac.Sources, now, endpoints); err != nil {
		t.Fatalf("scan: %v", err)
	}
}

func writeCache(t *testing.T, name string, value any) {
	t.Helper()
	if err := store.WriteJSON(store.Join(*out, name), value); err != nil {
		t.Fatal(err)
	}
}
