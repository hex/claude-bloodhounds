// ABOUTME: Tests how a feed is fetched through the caller's transport: the headers it sends, the error text a refused
// ABOUTME: request, an HTTP error and an oversized body give, each naming the URL, and an unavailable feed's error.
package feeds

import (
	"errors"
	"io"
	"net/http"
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

	zeroWire, err := RefreshZeroWire(t.TempDir(), scanTime, endpoints)

	if err != nil || zeroWire.State() != Unavailable || zeroWire.FetchedAt() != nil || zeroWire.FetchError() == nil ||
		*zeroWire.FetchError() != "https://feeds.example/zero-wire answered HTTP 503" || zeroWire.Briefings != nil {
		t.Errorf("RefreshZeroWire = %+v, %v; want unavailable with the fetch error and no briefings", zeroWire, err)
	}
}
