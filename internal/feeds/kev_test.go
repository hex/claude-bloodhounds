// ABOUTME: Tests the KEV catalog's checks no scan test reaches: each refusal's exact text, the fields and lengths kev.json
// ABOUTME: keeps, the 20 hours a cache is used for, a cache that holds null, and which dates an entry may carry.
package feeds

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

func TestAKEVDateIsARealDateInASCIIDigits(t *testing.T) {
	for text, want := range map[string]bool{
		"2026-11-01": true, "2024-02-29": true, "0001-01-01": true, "2026-02-29": false, "9999-99-99": false,
		"0000-01-01": false, "2026-11-01\n": false, "2026-1-01": false, "2026-11-00": false,
	} {
		if got := isDate(text); got != want {
			t.Errorf("isDate(%q) = %v, want %v", text, got, want)
		}
	}
}

func TestAKEVDateInDigitsOtherThanASCIIIsRefused(t *testing.T) {
	doc := map[string]any{"vulnerabilities": []any{map[string]any{"cveID": "CVE-2099-0001",
		"dateAdded": "\u0662\u0660\u0662\u0666-11-01"}}}

	_, err := parseKEV(doc)

	if want := "KEV entry 0 (CVE-2099-0001) has an invalid dateAdded"; err == nil || err.Error() != want {
		t.Errorf("parseKEV = %v, want %q", err, want)
	}
}

// catalogOf is a KEV catalog as CISA sends it, holding entries.
func catalogOf(entries ...any) map[string]any {
	return map[string]any{"catalogVersion": "2026.11.20", "vulnerabilities": entries}
}

func TestEachMalformedKEVCatalogIsRefusedWithItsReason(t *testing.T) {
	entry := func(fields map[string]any) map[string]any {
		kept := map[string]any{"cveID": "CVE-2099-0001", "dateAdded": "2026-11-01", "vendorProject": "Acme"}
		for name, value := range fields {
			kept[name] = value
		}
		return kept
	}
	cases := []struct {
		doc  any
		want string
	}{
		{[]any{}, "the KEV catalog has no vulnerabilities list"},
		{catalogOf(), "the KEV catalog has no entries"},
		{catalogOf("an entry"), "KEV entry 0 is not an object"},
		{catalogOf(entry(map[string]any{"cveID": "CVE-2099-001"})), "KEV entry 0 has an invalid cveID"},
		{catalogOf(entry(map[string]any{"cveID": "CVE-2099-0001\n"})), "KEV entry 0 has an invalid cveID"},
		{catalogOf(entry(map[string]any{"cveID": "cve-2099-0001"})), "KEV entry 0 has an invalid cveID"},
		{catalogOf(entry(nil), entry(map[string]any{"dateAdded": 20261101})),
			"KEV entry 1 (CVE-2099-0001) has an invalid dateAdded"},
		{catalogOf(entry(map[string]any{"vendorProject": "Acme\u200b"})),
			"every KEV entry holds a control or invisible character"},
		// Python wrote the str() of an array or an object, such as "['Acme']"; no catalog CISA sends holds one.
		{catalogOf(entry(map[string]any{"vendorProject": []any{"Acme"}})),
			"KEV entry 0 (CVE-2099-0001) has a vendorProject that is an array, not text, a number, a boolean or null"},
		{catalogOf(entry(map[string]any{"product": map[string]any{"name": "Widget"}})),
			"KEV entry 0 (CVE-2099-0001) has a product that is an object, not text, a number, a boolean or null"},
	}
	for _, c := range cases {
		_, err := parseKEV(c.doc)

		var refusal *feedError
		if !errors.As(err, &refusal) || err.Error() != c.want {
			t.Errorf("parseKEV(%v) = %v, want a *feedError %q", c.doc, err, c.want)
		}
	}
}

// answering is a client whose every request is answered with status and body, and counts them in requests.
func answering(status int, body string, requests *int) *http.Client {
	return &http.Client{Transport: answer(func(request *http.Request) (*http.Response, error) {
		*requests++
		return respond(status, body)(request)
	})}
}

// jsonFile is the file at path parsed as Python's json.load parses it.
func jsonFile(t *testing.T, path string) any {
	t.Helper()
	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(text, &doc); err != nil {
		t.Fatal(err)
	}
	return doc
}

func TestAFetchedCatalogIsWrittenWithTheFieldsTheScanUsesCut(t *testing.T) {
	data := t.TempDir()
	catalog := catalogOf(
		map[string]any{"cveID": "CVE-2099-0001", "dateAdded": "2026-11-01", "vendorProject": strings.Repeat("v", 201),
			"product": strings.Repeat("p", 201), "vulnerabilityName": strings.Repeat("n", 301), "notes": "Synthetic notes."},
		map[string]any{"cveID": "CVE-2099-0002", "dateAdded": "2026-11-02", "vendorProject": 0, "product": false,
			"vulnerabilityName": nil},
		map[string]any{"cveID": "CVE-2099-0003", "dateAdded": "2026-11-03", "vendorProject": "Acme", "product": "Widget",
			"vulnerabilityName": "Zero\u200bwidth"},
		map[string]any{"cveID": "CVE-2099-0004", "dateAdded": "2026-11-04", "vendorProject": 7, "product": true,
			"vulnerabilityName": 1.5},
	)
	text, err := json.Marshal(catalog)
	if err != nil {
		t.Fatal(err)
	}
	requests := 0

	kev, err := RefreshKEV(data, scanTime, Endpoints{KEV: "https://feeds.example/kev", Client: answering(200, string(text), &requests)})

	if err != nil || kev.State() != Fresh {
		t.Fatalf("RefreshKEV = %v, %v; want fresh", kev.Status, err)
	}
	want := map[string]any{"fetched_at": "2026-11-20T09:00:00Z", "catalog_version": "2026.11.20", "entries": []any{
		map[string]any{"cveID": "CVE-2099-0001", "dateAdded": "2026-11-01", "vendorProject": strings.Repeat("v", 200),
			"product": strings.Repeat("p", 200), "vulnerabilityName": strings.Repeat("n", 300)},
		map[string]any{"cveID": "CVE-2099-0002", "dateAdded": "2026-11-02", "vendorProject": "", "product": "",
			"vulnerabilityName": ""},
		map[string]any{"cveID": "CVE-2099-0004", "dateAdded": "2026-11-04", "vendorProject": "7", "product": "True",
			"vulnerabilityName": "1.5"},
	}, "left_out": []any{"CVE-2099-0003"}}
	if got := jsonFile(t, filepath.Join(data, "kev.json")); !reflect.DeepEqual(got, want) {
		t.Errorf("kev.json = %v\nwant %v", got, want)
	}
}

// writeKEVCache writes kev.json holding one entry, fetched the given time before the scan.
func writeKEVCache(t *testing.T, data string, age time.Duration) {
	t.Helper()
	cache := map[string]any{"fetched_at": formatTime(scanTime.Add(-age)), "catalog_version": "2026.11.19", "left_out": []any{},
		"entries": []any{map[string]any{"cveID": "CVE-2099-0001", "dateAdded": "2026-11-01", "vendorProject": "Acme",
			"product": "Widget", "vulnerabilityName": "Synthetic vulnerability"}}}
	text, err := json.Marshal(cache)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(data, "kev.json"), text, 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAKEVCacheIsUsedUntilItIs20HoursOld(t *testing.T) {
	cases := []struct {
		age       time.Duration
		requests  int
		fetchedAt string
	}{
		{20*time.Hour - time.Second, 0, "2026-11-19T13:00:01Z"},
		{20 * time.Hour, 1, "2026-11-20T09:00:00Z"},
	}
	for _, c := range cases {
		data := t.TempDir()
		writeKEVCache(t, data, c.age)
		requests := 0
		client := answering(200, `{"catalogVersion": "2026.11.20", "vulnerabilities": [{"cveID": "CVE-2099-0002", "dateAdded": "2026-11-20"}]}`,
			&requests)

		kev, err := RefreshKEV(data, scanTime, Endpoints{KEV: "https://feeds.example/kev", Client: client})

		if err != nil || kev.State() != Fresh || requests != c.requests || *kev.FetchedAt() != c.fetchedAt {
			t.Errorf("a cache %v old: RefreshKEV = %v, %v with %d requests; want fresh, fetched at %s, with %d", c.age,
				kev.Status, err, requests, c.fetchedAt, c.requests)
		}
	}
}

func TestACacheThatHoldsNullIsNoCache(t *testing.T) {
	data := t.TempDir()
	if err := os.WriteFile(filepath.Join(data, "kev.json"), []byte("null\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	requests := 0

	kev, err := RefreshKEV(data, scanTime, Endpoints{KEV: "https://feeds.example/kev", Client: answering(503, "busy", &requests)})

	if why, unavailable := kev.UnavailableBecause(); err != nil || !unavailable || why != "https://feeds.example/kev answered HTTP 503" {
		t.Errorf("RefreshKEV = %v, %v; want unavailable for the fetch alone, with no malformed cache", kev.Status, err)
	}
}

// Python's json module read NaN in kev.json and kept the cache, its catalog_version "nan"; Go refuses the file as JSON.
// The program writes no NaN.
func TestACacheHoldingNaNIsMalformed(t *testing.T) {
	data := t.TempDir()
	cache := `{"fetched_at": "2026-11-19T09:00:00Z", "catalog_version": NaN, "left_out": [], "entries": [{"cveID": "CVE-2099-0001", "dateAdded": "2026-11-01"}]}`
	if err := os.WriteFile(filepath.Join(data, "kev.json"), []byte(cache), 0o600); err != nil {
		t.Fatal(err)
	}
	requests := 0

	kev, err := RefreshKEV(data, scanTime, Endpoints{KEV: "https://feeds.example/kev", Client: answering(503, "busy", &requests)})

	want := "https://feeds.example/kev answered HTTP 503; the cache kev.json is malformed: it is not valid JSON"
	if why, unavailable := kev.UnavailableBecause(); err != nil || !unavailable || why != want {
		t.Errorf("RefreshKEV = %v, %v; want unavailable with %q", kev.Status, err, want)
	}
}
