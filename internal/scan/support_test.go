// ABOUTME: What the scan tests share: a temporary data folder, a fake Mac, and feeds that cannot be reached or that answer
// ABOUTME: from fixture files. It follows tests/support.py's ScanCase, with a transport in place of its feed server, so no
// ABOUTME: test opens a socket.

//go:build darwin

package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"claude-bloodhounds/internal/analyze"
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
		Client:   &http.Client{Transport: unreachable{}},
	}
}

// feedHost is the host whose requests the fixture feeds answer. downURL is a feed URL on another host, which refuses
// every request, as tests/support.py's DOWN_URL does.
const (
	feedHost = "feeds.example"
	downURL  = "https://down.example/unreachable"
)

// fixtureFeeds answers each request to feedHost from the file in its folder named after the request's path, and records
// each such request's path, as tests/support.py's FeedServer does. A path with no file answers HTTP 404, and a request to
// any other host is refused.
type fixtureFeeds struct {
	t        *testing.T
	folder   string
	mu       sync.Mutex
	requests []string
}

func newFixtureFeeds(t *testing.T) *fixtureFeeds {
	return &fixtureFeeds{t: t, folder: t.TempDir()}
}

// endpoints are KEV and EPSS answered by the fixtures. Zero Wire refuses every request: a Zero Wire answer stops a scan
// until Zero Wire's slice reads it.
func (f *fixtureFeeds) endpoints() feeds.Endpoints {
	return feeds.Endpoints{
		KEV:      "https://" + feedHost + "/kev",
		EPSS:     "https://" + feedHost + "/epss",
		ZeroWire: "https://down.example/zero-wire",
		Client:   &http.Client{Transport: f},
	}
}

func (f *fixtureFeeds) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Host != feedHost {
		return nil, errors.New("connection refused")
	}
	f.mu.Lock()
	f.requests = append(f.requests, request.URL.Path)
	f.mu.Unlock()
	status, body, err := f.answer(request.URL.Path, request.URL.RawQuery)
	if err != nil {
		return nil, err
	}
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
}

// answer is the body file for path, or for /epss with no body file the rows of the scores file for the CVE ids the query
// asks for, each score with nine decimals.
func (f *fixtureFeeds) answer(path, query string) (int, string, error) {
	name := strings.TrimPrefix(path, "/")
	body, err := os.ReadFile(filepath.Join(f.folder, name+".body"))
	if err == nil {
		return http.StatusOK, string(body), nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return 0, "", err
	}
	if name != "epss" {
		return http.StatusNotFound, "", nil
	}
	text, err := os.ReadFile(filepath.Join(f.folder, "epss.scores"))
	if err != nil {
		return 0, "", err
	}
	var scores map[string]float64
	if err := json.Unmarshal(text, &scores); err != nil {
		return 0, "", err
	}
	var asked []string
	if cves, found := strings.CutPrefix(query, "cve="); found {
		asked = strings.Split(cves, ",")
	}
	data := []map[string]any{}
	for _, cve := range asked {
		if score, known := scores[cve]; known {
			data = append(data, map[string]any{"cve": cve, "epss": fmt.Sprintf("%.9f", score), "percentile": "0.5",
				"date": "2026-11-20"})
		}
	}
	answer, err := json.Marshal(map[string]any{"status": "OK", "status-code": 200, "total": len(data), "data": data})
	return http.StatusOK, string(answer), err
}

func (f *fixtureFeeds) write(name, text string) {
	f.t.Helper()
	if err := os.WriteFile(filepath.Join(f.folder, name), []byte(text), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

// respond makes the feed at path answer body as it is.
func (f *fixtureFeeds) respond(path, body string) {
	f.write(strings.TrimPrefix(path, "/")+".body", body)
}

// kev makes the KEV feed answer a catalog of entries, shaped as CISA sends it.
func (f *fixtureFeeds) kev(entries ...map[string]any) {
	f.t.Helper()
	if entries == nil {
		entries = []map[string]any{}
	}
	text, err := json.Marshal(map[string]any{"title": "synthetic", "catalogVersion": "2099.01.01",
		"dateReleased": "2026-11-20T00:00:00.000Z", "count": len(entries), "vulnerabilities": entries})
	if err != nil {
		f.t.Fatal(err)
	}
	f.respond("/kev", string(text))
}

// epss makes the EPSS feed answer the scores of the CVE ids each request asks for, from scores.
func (f *fixtureFeeds) epss(scores map[string]float64) {
	f.t.Helper()
	text, err := json.Marshal(scores)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(f.folder, "epss.body")); err != nil && !errors.Is(err, os.ErrNotExist) {
		f.t.Fatal(err)
	}
	f.write("epss.scores", string(text))
}

// requested are the paths of the requests the fixtures answered, in order.
func (f *fixtureFeeds) requested() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.requests)
}

// kevEntry is a KEV catalog entry as CISA sends it, with tests/support.py's kev_entry's fields.
func kevEntry(cve, vendor, product, added string) map[string]any {
	return map[string]any{"cveID": cve, "vendorProject": vendor, "product": product,
		"vulnerabilityName": "Synthetic vulnerability", "dateAdded": added, "shortDescription": "Synthetic description.",
		"requiredAction": "Apply updates.", "dueDate": "2026-12-31", "knownRansomwareCampaignUse": "Unknown", "notes": "",
		"cwes": []any{}}
}

type scanCase struct {
	t        *testing.T
	data     string
	mac      *fakemac.Mac
	feeds    feeds.Endpoints
	fixtures *fixtureFeeds
}

func newScanCase(t *testing.T) *scanCase {
	data := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	return &scanCase{t: t, data: data, mac: fakemac.New(t), feeds: downFeeds()}
}

// newFeedCase is a scan case whose KEV and EPSS feeds answer from fixtures, with tests/support.py's ScanCase's catalog of
// one entry and no EPSS scores.
func newFeedCase(t *testing.T) *scanCase {
	c := newScanCase(t)
	c.fixtures = newFixtureFeeds(t)
	c.feeds = c.fixtures.endpoints()
	c.fixtures.kev(kevEntry("CVE-2099-9999", "Nobody", "Nothing Here", "2026-01-01"))
	c.fixtures.epss(map[string]float64{})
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

// collectorErrors builds the errors list snapshot.json holds, from collector and message pairs.
func collectorErrors(pairs ...string) []any {
	errs := []any{}
	for i := 0; i < len(pairs); i += 2 {
		errs = append(errs, map[string]any{"collector": pairs[i], "message": pairs[i+1]})
	}
	return errs
}
