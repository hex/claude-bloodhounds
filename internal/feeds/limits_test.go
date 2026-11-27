// ABOUTME: Tests what a feed request may cost: the client gives up after 30 s, each feed refuses a body over its limit
// ABOUTME: (32 MiB for KEV, 4 MiB for EPSS and Zero Wire), and EPSS asks for at most 100 CVE ids a request.
package feeds

import (
	"fmt"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var scanTime = time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)

func TestTheFeedClientGivesUpAfter30Seconds(t *testing.T) {
	if got := DefaultEndpoints().Client.Timeout; got != 30*time.Second {
		t.Errorf("timeout = %v, want 30s", got)
	}
}

// jsonText is a JSON string of exactly size bytes, which no feed accepts as its answer.
func jsonText(size int) string {
	return `"` + strings.Repeat("a", size-2) + `"`
}

func TestEachFeedRefusesABodyOverItsLimit(t *testing.T) {
	const kevLimit, smallLimit = 32 * 1024 * 1024, 4 * 1024 * 1024
	refresh := map[string]func(Endpoints) (Status, error){
		"kev": func(e Endpoints) (Status, error) {
			kev, err := RefreshKEV(t.TempDir(), scanTime, e)
			return kev.Status, err
		},
		"epss": func(e Endpoints) (Status, error) {
			epss, err := RefreshEPSS(t.TempDir(), []string{"CVE-2099-0001"}, scanTime, e)
			return epss.Status, err
		},
		"zero-wire": RefreshZeroWire,
	}
	cases := []struct {
		feed string
		size int
		want string
	}{
		{"kev", kevLimit + 1, "https://feeds.example/kev sent more than 33554432 bytes"},
		{"kev", kevLimit, "the KEV catalog has no vulnerabilities list"},
		{"epss", smallLimit + 1, "https://feeds.example/epss?cve=CVE-2099-0001 sent more than 4194304 bytes"},
		{"epss", smallLimit, "the EPSS answer has no data list"},
		{"zero-wire", smallLimit + 1, "https://feeds.example/zero-wire sent more than 4194304 bytes"},
	}
	for _, c := range cases {
		endpoints := Endpoints{KEV: "https://feeds.example/kev", EPSS: "https://feeds.example/epss",
			ZeroWire: "https://feeds.example/zero-wire", Client: &http.Client{Transport: respond(200, jsonText(c.size))}}

		status, err := refresh[c.feed](endpoints)

		if err != nil || status.State() != Unavailable || status.FetchError() == nil || *status.FetchError() != c.want {
			t.Errorf("%s with %d bytes = %v, %v; want unavailable with %q", c.feed, c.size, status, err, c.want)
		}
	}

	endpoints := Endpoints{ZeroWire: "https://feeds.example/zero-wire",
		Client: &http.Client{Transport: respond(200, jsonText(smallLimit))}}
	_, err := RefreshZeroWire(endpoints)
	want := "this build cannot read the Zero Wire feed that https://feeds.example/zero-wire sent yet, so the scan stops"
	if err == nil || err.Error() != want {
		t.Errorf("zero-wire with %d bytes = %v, want %q", smallLimit, err, want)
	}
}

func TestEPSSAsksForAHundredCVEIdsARequestInSortedOrder(t *testing.T) {
	var mu sync.Mutex
	var asked [][]string
	client := &http.Client{Transport: answer(func(request *http.Request) (*http.Response, error) {
		mu.Lock()
		asked = append(asked, strings.Split(strings.TrimPrefix(request.URL.RawQuery, "cve="), ","))
		mu.Unlock()
		return respond(200, `{"data": []}`)(request)
	})}
	var cves []string
	for n := 150; n >= 1; n-- {
		cves = append(cves, fmt.Sprintf("CVE-2099-%04d", n))
	}

	epss, err := RefreshEPSS(t.TempDir(), cves, scanTime, Endpoints{EPSS: "https://feeds.example/epss", Client: client})

	if err != nil || epss.State() != Fresh {
		t.Fatalf("RefreshEPSS = %v, %v; want fresh", epss.Status, err)
	}
	got := [][]string{}
	for _, ids := range asked {
		got = append(got, []string{strconv.Itoa(len(ids)), ids[0], ids[len(ids)-1]})
	}
	want := [][]string{{"100", "CVE-2099-0001", "CVE-2099-0100"}, {"50", "CVE-2099-0101", "CVE-2099-0150"}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("requests (count, first id, last id) = %q, want %q", got, want)
	}
}

func TestOneFailedEPSSRequestDiscardsTheOthersAnswers(t *testing.T) {
	requests := 0
	client := &http.Client{Transport: answer(func(request *http.Request) (*http.Response, error) {
		requests++
		if requests == 2 {
			return respond(503, "busy")(request)
		}
		return respond(200, `{"data": [{"cve": "CVE-2099-0001", "epss": "0.5"}]}`)(request)
	})}
	var cves []string
	for n := 1; n <= 101; n++ {
		cves = append(cves, fmt.Sprintf("CVE-2099-%04d", n))
	}

	epss, err := RefreshEPSS(t.TempDir(), cves, scanTime, Endpoints{EPSS: "https://feeds.example/epss", Client: client})

	want := "https://feeds.example/epss?cve=CVE-2099-0101 answered HTTP 503"
	if err != nil || epss.State() != Unavailable || *epss.FetchError() != want || len(epss.Scores) != 0 {
		t.Errorf("RefreshEPSS = %v, %v, %v; want unavailable with %q and no scores", epss.Status, epss.Scores, err, want)
	}
}
