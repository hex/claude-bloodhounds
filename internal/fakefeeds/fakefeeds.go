// ABOUTME: Feeds for tests that answer from fixture files through an HTTP transport, as tests/support.py's FeedServer
// ABOUTME: does from 127.0.0.1, so no test opens a socket; and the KEV entries and Zero Wire items they serve.
package fakefeeds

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

	"claude-bloodhounds/internal/feeds"
)

// Host is the host whose requests the fixtures answer.
const Host = "feeds.example"

// Fixtures answers each request to Host from the file in its folder named after the request's path, and records each
// such request's path, as tests/support.py's FeedServer does. A path with no file answers HTTP 404, and a request to any
// other host is refused.
type Fixtures struct {
	t        testing.TB
	folder   string
	mu       sync.Mutex
	requests []string
}

// New is fixtures that answer HTTP 404 for every feed until a test gives them a body.
func New(t testing.TB) *Fixtures {
	return &Fixtures{t: t, folder: t.TempDir()}
}

// Endpoints are the three feeds and OSV's records answered by the fixtures, an OSV record at /osv/<id>.
func (f *Fixtures) Endpoints() feeds.Endpoints {
	return feeds.Endpoints{
		KEV:      "https://" + Host + "/kev",
		EPSS:     "https://" + Host + "/epss",
		ZeroWire: "https://" + Host + "/zero-wire",
		OSV:      "https://" + Host + "/osv/",
		Client:   &http.Client{Transport: f},
	}
}

func (f *Fixtures) RoundTrip(request *http.Request) (*http.Response, error) {
	if request.URL.Host != Host {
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
func (f *Fixtures) answer(path, query string) (int, string, error) {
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

func (f *Fixtures) write(name, text string) {
	f.t.Helper()
	if err := os.MkdirAll(filepath.Dir(filepath.Join(f.folder, name)), 0o700); err != nil {
		f.t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(f.folder, name), []byte(text), 0o600); err != nil {
		f.t.Fatal(err)
	}
}

// Respond makes the feed at path answer body as it is.
func (f *Fixtures) Respond(path, body string) {
	f.write(strings.TrimPrefix(path, "/")+".body", body)
}

// KEV makes the KEV feed answer a catalog of entries, shaped as CISA sends it.
func (f *Fixtures) KEV(entries ...map[string]any) {
	f.t.Helper()
	if entries == nil {
		entries = []map[string]any{}
	}
	text, err := json.Marshal(map[string]any{"title": "synthetic", "catalogVersion": "2099.01.01",
		"dateReleased": "2026-11-20T00:00:00.000Z", "count": len(entries), "vulnerabilities": entries})
	if err != nil {
		f.t.Fatal(err)
	}
	f.Respond("/kev", string(text))
}

// EPSS makes the EPSS feed answer the scores of the CVE ids each request asks for, from scores.
func (f *Fixtures) EPSS(scores map[string]float64) {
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

// ZeroWire makes the Zero Wire feed answer the items, shaped as Cloudflare Radar sends its JSON feed.
func (f *Fixtures) ZeroWire(items ...map[string]any) {
	f.t.Helper()
	if items == nil {
		items = []map[string]any{}
	}
	text, err := json.Marshal(map[string]any{"version": "https://jsonfeed.org/version/1.1",
		"title": "Zero Wire | Cloudflare Radar", "home_page_url": "https://radar.cloudflare.com/zero-wire", "items": items})
	if err != nil {
		f.t.Fatal(err)
	}
	f.Respond("/zero-wire", string(text))
}

// OSV makes OSV answer the record at its id, as api.osv.dev sends one.
func (f *Fixtures) OSV(record map[string]any) {
	f.t.Helper()
	text, err := json.Marshal(record)
	if err != nil {
		f.t.Fatal(err)
	}
	f.Respond("/osv/"+record["id"].(string), string(text))
}

// Requested are the paths of the requests the fixtures answered, in order.
func (f *Fixtures) Requested() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.requests)
}

// KEVEntry is a KEV catalog entry as CISA sends it, with tests/support.py's kev_entry's fields.
func KEVEntry(cve, vendor, product, added string) map[string]any {
	return map[string]any{"cveID": cve, "vendorProject": vendor, "product": product,
		"vulnerabilityName": "Synthetic vulnerability", "dateAdded": added, "shortDescription": "Synthetic description.",
		"requiredAction": "Apply updates.", "dueDate": "2026-12-31", "knownRansomwareCampaignUse": "Unknown", "notes": "",
		"cwes": []any{}}
}

// Briefing is a Zero Wire feed item shaped as Cloudflare Radar sends it, with tests/support.py's briefing's fields,
// among them the prose the scan must not keep. reviewed is its review date, 2026-11-19 when empty.
func Briefing(slug, title string, cves, tags []string, reviewed string) map[string]any {
	if reviewed == "" {
		reviewed = "2026-11-19"
	}
	url := "https://radar.cloudflare.com/zero-wire/" + slug
	return map[string]any{"id": url, "url": url, "title": title, "summary": "Synthetic summary.",
		"content_text": "Synthetic body.", "date_published": reviewed + "T00:00:00Z", "date_modified": reviewed + "T00:00:00Z",
		"tags": tags, "_zero_wire": map[string]any{"about": "https://radar.cloudflare.com/zero-wire/feed/schema.json",
			"slug": slug, "main_action": "patch", "last_reviewed": reviewed, "summary": "Synthetic summary.", "cves": cves,
			"recommended_action_steps": []any{map[string]any{"text": "Synthetic step.", "links": []any{}}},
			"assessment_prompt":        "Synthetic prompt.", "updates": []any{}, "sources": []any{}}}
}
