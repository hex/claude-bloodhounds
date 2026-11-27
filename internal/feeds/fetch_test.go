// ABOUTME: Tests how a feed is fetched through the caller's transport: the headers it sends, the error text a refused
// ABOUTME: request, an HTTP error and an oversized body give, each naming the URL, and Zero Wire's refusal to be read.
package feeds

import (
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type answer func(*http.Request) (*http.Response, error)

func (a answer) RoundTrip(request *http.Request) (*http.Response, error) { return a(request) }

func respond(status int, body string) answer {
	return func(request *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: status, Body: io.NopCloser(strings.NewReader(body)), Request: request}, nil
	}
}

func TestAFeedRequestNamesTheClientAndAsksForJSON(t *testing.T) {
	var headers http.Header
	client := &http.Client{Transport: answer(func(request *http.Request) (*http.Response, error) {
		headers = request.Header
		return respond(200, `{"ok": 1}`)(request)
	})}

	if _, err := fetchJSON(client, "https://feeds.example/kev", 100); err != nil {
		t.Fatal(err)
	}

	if headers.Get("User-Agent") != "claude-bloodhounds" || headers.Get("Accept") != "application/json" {
		t.Errorf("headers = %v, want User-Agent claude-bloodhounds and Accept application/json", headers)
	}
}

func TestAFailedFetchSaysWhatFailedAndNamesTheURL(t *testing.T) {
	cases := []struct {
		transport answer
		limit     int64
		want      string
	}{
		{func(*http.Request) (*http.Response, error) { return nil, errors.New("connection refused") }, 100,
			"could not fetch https://feeds.example/kev: connection refused"},
		{respond(503, "busy"), 100, "https://feeds.example/kev answered HTTP 503"},
		{respond(200, `{"vulnerabilities": []}`), 10, "https://feeds.example/kev sent more than 10 bytes"},
		{respond(200, `{"a": 1} {"b": 2}`), 100, "https://feeds.example/kev sent invalid JSON: more than one value"},
	}
	for _, c := range cases {
		_, err := fetchJSON(&http.Client{Transport: c.transport}, "https://feeds.example/kev", c.limit)

		var failed *feedError
		if !errors.As(err, &failed) || err.Error() != c.want {
			t.Errorf("fetchJSON error = %v, want a *feedError %q", err, c.want)
		}
	}
}

func TestAnUnavailableFeedKeepsItsFetchError(t *testing.T) {
	endpoints := Endpoints{ZeroWire: "https://feeds.example/zero-wire", Client: &http.Client{Transport: respond(503, "busy")}}

	status, err := RefreshZeroWire(endpoints)

	if err != nil || status.State() != Unavailable || status.FetchedAt() != nil || status.FetchError() == nil ||
		*status.FetchError() != "https://feeds.example/zero-wire answered HTTP 503" {
		t.Errorf("RefreshZeroWire = %+v, %v; want unavailable with the fetch error", status, err)
	}
}

func TestAZeroWireAnswerOrCacheThisBuildCannotReadStopsTheScan(t *testing.T) {
	endpoints := Endpoints{ZeroWire: "https://feeds.example/zero-wire", Client: &http.Client{Transport: respond(200, `{"items": []}`)}}

	_, err := RefreshZeroWire(endpoints)

	want := "this build cannot read the Zero Wire feed that https://feeds.example/zero-wire sent yet, so the scan stops"
	if err == nil || err.Error() != want {
		t.Errorf("RefreshZeroWire error = %v, want %q", err, want)
	}

	data := t.TempDir()
	if err := RefuseZeroWireCache(data); err != nil {
		t.Errorf("RefuseZeroWireCache with no cache = %v, want nil", err)
	}
	for _, name := range []string{"kev.json", "epss.json"} {
		if err := os.WriteFile(filepath.Join(data, name), []byte("{}"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := RefuseZeroWireCache(data); err != nil {
		t.Errorf("RefuseZeroWireCache with KEV and EPSS caches = %v, want nil", err)
	}
	cache := filepath.Join(data, "zero_wire.json")
	if err := os.WriteFile(cache, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}

	err = RefuseZeroWireCache(data)

	want = "this build cannot read the feed cache " + cache + " yet, so the scan stops"
	if err == nil || err.Error() != want {
		t.Errorf("RefuseZeroWireCache error = %v, want %q", err, want)
	}
}
