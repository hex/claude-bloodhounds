// ABOUTME: What the scan tests share: a temporary data folder, a fake Mac, and feeds that cannot be reached or that answer
// ABOUTME: from fixture files. It follows tests/support.py's ScanCase, with a transport in place of its feed server, so no
// ABOUTME: test opens a socket.

//go:build darwin

package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"claude-bloodhounds/internal/analyze"
	"claude-bloodhounds/internal/fakefeeds"
	"claude-bloodhounds/internal/fakemac"
	"claude-bloodhounds/internal/feeds"
)

var now = time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)

func TestMain(m *testing.M) {
	fakemac.Main(m)
}

// unreachable is a transport that refuses every request, as a feed server that is down does.
type unreachable struct{}

func (unreachable) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("connection refused")
}

// downFeeds are the three feed URLs answered by a transport that refuses every request.
func downFeeds() feeds.Endpoints {
	return feeds.Endpoints{
		KEV:      "https://feeds.example/kev",
		EPSS:     "https://feeds.example/epss",
		ZeroWire: "https://feeds.example/zero-wire",
		OSV:      "https://feeds.example/osv/",
		Client:   &http.Client{Transport: unreachable{}},
	}
}

// downURL is a feed URL on a host the fixture feeds do not answer, which refuses every request, as tests/support.py's
// DOWN_URL does.
const downURL = "https://down.example/unreachable"

// kevEntry and briefing are the KEV entry and the Zero Wire item tests/support.py's kev_entry and briefing build.
var (
	kevEntry = fakefeeds.KEVEntry
	briefing = fakefeeds.Briefing
)

type scanCase struct {
	t        *testing.T
	data     string
	mac      *fakemac.Mac
	feeds    feeds.Endpoints
	fixtures *fakefeeds.Fixtures
}

func newScanCase(t *testing.T) *scanCase {
	data := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	return &scanCase{t: t, data: data, mac: fakemac.New(t), feeds: downFeeds()}
}

// newFeedCase is a scan case whose feeds answer from fixtures, with tests/support.py's ScanCase's KEV catalog of one
// entry, no EPSS scores and one Zero Wire briefing.
func newFeedCase(t *testing.T) *scanCase {
	c := newScanCase(t)
	c.fixtures = fakefeeds.New(t)
	c.feeds = c.fixtures.Endpoints()
	c.fixtures.KEV(kevEntry("CVE-2099-9999", "Nobody", "Nothing Here", "2026-01-01"))
	c.fixtures.EPSS(map[string]float64{})
	c.fixtures.ZeroWire(briefing("synthetic-briefing", "Synthetic briefing", []string{"CVE-2099-9998"},
		[]string{"Nothing Here"}, ""))
	return c
}

func (c *scanCase) scan(at time.Time) analyze.Doc {
	c.t.Helper()
	return c.scanWith(at, c.feeds)
}

// scanWith scans at the moment given, fetching the feeds at endpoints.
func (c *scanCase) scanWith(at time.Time, endpoints feeds.Endpoints) analyze.Doc {
	c.t.Helper()
	doc, err := Run(c.data, c.mac.Sources, at, endpoints)
	if err != nil {
		c.t.Fatalf("scan at %s: %v", at, err)
	}
	return doc
}

func (c *scanCase) read(name string) string {
	c.t.Helper()
	text, err := os.ReadFile(filepath.Join(c.data, name))
	if err != nil {
		c.t.Fatal(err)
	}
	return string(text)
}

// snapshot is snapshot.json parsed as Python's json.load parses it, so tests compare what the file holds.
func (c *scanCase) snapshot() map[string]any {
	c.t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(c.read("snapshot.json")), &doc); err != nil {
		c.t.Fatal(err)
	}
	return doc
}

// findingsJSON is findings.json parsed as Python's json.load parses it, so tests compare the keys the file holds.
func (c *scanCase) findingsJSON() map[string]any {
	c.t.Helper()
	var doc map[string]any
	if err := json.Unmarshal([]byte(c.read("findings.json")), &doc); err != nil {
		c.t.Fatal(err)
	}
	return doc
}

// findingIn is the one finding of a parsed findings.json with the fingerprint.
func (c *scanCase) findingIn(doc map[string]any, fingerprint string) map[string]any {
	c.t.Helper()
	var matches []map[string]any
	for _, item := range doc["findings"].([]any) {
		if found := item.(map[string]any); found["fingerprint"] == fingerprint {
			matches = append(matches, found)
		}
	}
	if len(matches) != 1 {
		c.t.Fatalf("expected one finding %s in findings.json, got %d", fingerprint, len(matches))
	}
	return matches[0]
}

func (c *scanCase) finding(doc analyze.Doc, fingerprint string) analyze.Finding {
	c.t.Helper()
	var matches []analyze.Finding
	for _, item := range doc.Findings {
		if item.Fingerprint == fingerprint {
			matches = append(matches, item)
		}
	}
	if len(matches) != 1 {
		c.t.Fatalf("expected one finding %s, got fingerprints %v", fingerprint, fingerprints(doc))
	}
	return matches[0]
}

// score writes an EPSS score for a failure message, or None when it is unknown, as Python prints it.
func score(epss *float64) string {
	if epss == nil {
		return "None"
	}
	return fmt.Sprint(*epss)
}

func fingerprints(doc analyze.Doc) []string {
	var names []string
	for _, item := range doc.Findings {
		names = append(names, item.Fingerprint)
	}
	slices.Sort(names)
	return names
}

// coverageFingerprints are the fingerprints of doc's coverage findings, in order.
func coverageFingerprints(doc analyze.Doc) []string {
	var names []string
	for _, fingerprint := range fingerprints(doc) {
		if strings.HasPrefix(fingerprint, "coverage:") {
			names = append(names, fingerprint)
		}
	}
	return names
}

// collectorErrors builds the errors list snapshot.json holds, from collector and message pairs.
func collectorErrors(pairs ...string) []any {
	errs := []any{}
	for i := 0; i < len(pairs); i += 2 {
		errs = append(errs, map[string]any{"collector": pairs[i], "message": pairs[i+1]})
	}
	return errs
}

// partialErrors builds the errors snapshot.json holds for items a collector skipped while it filled its section, from
// collector and message pairs.
func partialErrors(pairs ...string) []any {
	errs := []any{}
	for i := 0; i < len(pairs); i += 2 {
		errs = append(errs, map[string]any{"collector": pairs[i], "message": pairs[i+1], "partial": true})
	}
	return errs
}
