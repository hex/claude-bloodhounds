// ABOUTME: What the scan tests share: a temporary data folder, a fake Mac and feeds that cannot be reached.
// ABOUTME: It follows tests/support.py's ScanCase, with a transport in place of a feed server, so no test opens a socket.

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

type scanCase struct {
	t     *testing.T
	data  string
	mac   *fakemac.Mac
	feeds feeds.Endpoints
}

func newScanCase(t *testing.T) *scanCase {
	data := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	return &scanCase{t: t, data: data, mac: fakemac.New(t), feeds: downFeeds()}
}

func (c *scanCase) scan(at time.Time) analyze.Doc {
	c.t.Helper()
	doc, err := Run(c.data, c.mac.Sources, at, c.feeds)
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
