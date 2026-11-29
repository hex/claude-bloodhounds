// ABOUTME: Tests what a feed request may cost: 30 s for each read or write but no limit on a slow download, a body limit
// ABOUTME: per feed (32 MiB for KEV, 4 MiB for EPSS and Zero Wire), and at most 100 CVE ids an EPSS request.
package feeds

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

var scanTime = time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)

// pipeServer is a dial function whose connection is one end of an in-memory pipe, served by a feed server that reads
// one request and writes the parts, pausing for the given time before each. After the last part it keeps the connection
// open and silent for 30 s, or until the test ends, so a client with no limit fails on the close instead of waiting.
func pipeServer(t *testing.T, parts []string, pause time.Duration) func(context.Context, string, string) (net.Conn, error) {
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	return func(context.Context, string, string) (net.Conn, error) {
		client, server := net.Pipe()
		go func() {
			defer server.Close()
			if _, err := http.ReadRequest(bufio.NewReader(server)); err != nil {
				t.Errorf("the feed server could not read the request: %v", err)
				return
			}
			for _, part := range parts {
				time.Sleep(pause)
				if _, err := server.Write([]byte(part)); err != nil {
					return
				}
			}
			select {
			case <-done:
			case <-time.After(30 * time.Second):
			}
		}()
		return client, nil
	}
}

// deadlineConn records how far ahead of the moment of the call each read and write deadline is set.
type deadlineConn struct {
	net.Conn
	mu        sync.Mutex
	deadlines []time.Duration
}

func (c *deadlineConn) record(deadline time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.deadlines = append(c.deadlines, time.Until(deadline))
}

func (c *deadlineConn) SetReadDeadline(deadline time.Time) error {
	c.record(deadline)
	return c.Conn.SetReadDeadline(deadline)
}

func (c *deadlineConn) SetWriteDeadline(deadline time.Time) error {
	c.record(deadline)
	return c.Conn.SetWriteDeadline(deadline)
}

func TestTheFeedClientGivesEachReadAndWrite30Seconds(t *testing.T) {
	body := `{"ok": 1}`
	serve := pipeServer(t, []string{fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)}, 0)
	var conn *deadlineConn
	dial := func(ctx context.Context, network, address string) (net.Conn, error) {
		pipe, err := serve(ctx, network, address)
		conn = &deadlineConn{Conn: pipe}
		return conn, err
	}

	if _, err := fetchJSON(feedClient(dial, timeout), "http://feeds.example/kev", 100); err != nil {
		t.Fatal(err)
	}

	conn.mu.Lock()
	defer conn.mu.Unlock()
	if len(conn.deadlines) == 0 {
		t.Fatal("the client set no deadline")
	}
	for _, ahead := range conn.deadlines {
		if ahead <= 29*time.Second || ahead > 30*time.Second {
			t.Errorf("deadlines set %v ahead, want each 30 s", conn.deadlines)
			break
		}
	}
}

func TestAReadThatWaitsTooLongFailsWhileASlowDownloadSucceeds(t *testing.T) {
	// The parts come 100 ms apart and take longer in all than the 1 s idle limit, which only a wait of 1 s reaches.
	const idle, pause = time.Second, 100 * time.Millisecond
	body := `{"items": [` + strings.Repeat(`"aaaaaaaa", `, 13) + `"aaaaaaaa"]}`
	parts := []string{fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", len(body))}
	for i := 0; i < len(body); i += 10 {
		parts = append(parts, body[i:min(i+10, len(body))])
	}
	if total := time.Duration(len(parts)) * pause; total < idle+idle/2 {
		t.Fatalf("the response's %d parts take %v, want at least 1.5 s", len(parts), total)
	}

	doc, err := fetchJSON(feedClient(pipeServer(t, parts, pause), idle), "http://feeds.example/kev", 1000)

	fields, _ := doc.(map[string]any)
	if items, _ := fields["items"].([]any); err != nil || len(items) != 14 {
		t.Errorf("slow download = %v, %v; want 14 items", doc, err)
	}
	for _, c := range []struct {
		parts []string
		want  string
	}{
		{[]string{}, "could not fetch http://feeds.example/kev: read pipe: i/o timeout"},
		{parts[:3], "could not fetch http://feeds.example/kev: read pipe: i/o timeout"},
	} {
		_, err := fetchJSON(feedClient(pipeServer(t, c.parts, 0), idle), "http://feeds.example/kev", 1000)

		var failed *feedError
		if !errors.As(err, &failed) || err.Error() != c.want {
			t.Errorf("a server that stops after %d parts: %v, want a *feedError %q", len(c.parts), err, c.want)
		}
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
		"zero-wire": func(e Endpoints) (Status, error) {
			zeroWire, err := RefreshZeroWire(t.TempDir(), scanTime, e)
			return zeroWire.Status, err
		},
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
		{"zero-wire", smallLimit, "the Zero Wire feed has no items list"},
	}
	for _, c := range cases {
		endpoints := Endpoints{KEV: "https://feeds.example/kev", EPSS: "https://feeds.example/epss",
			ZeroWire: "https://feeds.example/zero-wire", Client: &http.Client{Transport: respond(200, jsonText(c.size))}}

		status, err := refresh[c.feed](endpoints)

		if err != nil || status.State() != Unavailable || status.FetchError() == nil || *status.FetchError() != c.want {
			t.Errorf("%s with %d bytes = %v, %v; want unavailable with %q", c.feed, c.size, status, err, c.want)
		}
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
