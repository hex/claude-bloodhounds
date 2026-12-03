// ABOUTME: Fetches one feed as JSON: a bounded body, 30 s at most for each read or write, and errors that name the URL
// ABOUTME: and what failed. The client is the caller's, so tests answer through a transport and open no socket.
package feeds

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"time"
	"unicode/utf8"
)

const (
	userAgent     = "claude-bloodhounds"
	timeout       = 30 * time.Second
	kevLimit      = 32 * 1024 * 1024
	epssLimit     = 4 * 1024 * 1024
	zeroWireLimit = 4 * 1024 * 1024
	osvLimit      = 1024 * 1024
)

// Endpoints are the three feed URLs, the start of OSV's URL for one record by id, and the HTTP client that fetches them.
type Endpoints struct {
	KEV      string
	EPSS     string
	ZeroWire string
	OSV      string
	Client   *http.Client
}

// DefaultEndpoints are CISA's KEV catalog, FIRST's EPSS API, Cloudflare Radar's Zero Wire feed and OSV's records,
// fetched by a client that gives up when a connection takes 30 s to connect or to complete one read or write.
func DefaultEndpoints() Endpoints {
	dialer := &net.Dialer{Timeout: timeout}
	return Endpoints{
		KEV:      "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
		EPSS:     "https://api.first.org/data/v1/epss",
		ZeroWire: "https://radar.cloudflare.com/zero-wire/feed?format=json",
		OSV:      "https://api.osv.dev/v1/vulns/",
		Client:   feedClient(dialer.DialContext, timeout),
	}
}

// feedClient is an HTTP client whose connections, opened by dial, fail a read or write that waits longer than idle, as a
// socket with urllib's timeout does. Nothing bounds the whole exchange, so a slow download that keeps arriving succeeds.
func feedClient(dial func(ctx context.Context, network, address string) (net.Conn, error), idle time.Duration) *http.Client {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := dial(ctx, network, address)
		if err != nil {
			return nil, err
		}
		return &idleLimitedConn{Conn: conn, idle: idle}, nil
	}
	// The TLS handshake's reads and writes have the idle limit, as urllib's do, not a limit of their own.
	transport.TLSHandshakeTimeout = 0
	return &http.Client{Transport: transport}
}

// idleLimitedConn is a connection on which each read and each write fails once it has waited idle.
type idleLimitedConn struct {
	net.Conn
	idle time.Duration
}

func (c *idleLimitedConn) Read(b []byte) (int, error) {
	if err := c.Conn.SetReadDeadline(time.Now().Add(c.idle)); err != nil {
		return 0, err
	}
	return c.Conn.Read(b)
}

func (c *idleLimitedConn) Write(b []byte) (int, error) {
	if err := c.Conn.SetWriteDeadline(time.Now().Add(c.idle)); err != nil {
		return 0, err
	}
	return c.Conn.Write(b)
}

// feedError is a feed that could not be fetched, or an answer or cache that is not the shape it should be. Its message
// becomes the feed's error in findings.json and the report. unreached is true when no answer came at all (the connection
// failed, broke off or passed its deadline), and status is the HTTP status of an answer refused for it, 0 otherwise.
type feedError struct {
	message   string
	unreached bool
	status    int
}

func (e *feedError) Error() string { return e.message }

func refused(format string, args ...any) error {
	return &feedError{message: fmt.Sprintf(format, args...)}
}

// decodeJSON reads body as UTF-8 text holding one JSON value with only whitespace around it. Python's json.loads also
// read a byte order mark, UTF-16 and UTF-32 text, and NaN and Infinity, which no feed sends; decodeJSON refuses them.
// Numbers stay decimal text, so a number too large for a float is one bad value, not a failed parse.
func decodeJSON(body []byte) (any, error) {
	if !utf8.Valid(body) {
		return nil, errors.New("it is not UTF-8 text")
	}
	var doc any
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := decoder.Decode(&doc); err != nil {
		return nil, err
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errors.New("more than one value")
	}
	return doc, nil
}

// fetchJSON fetches address and parses its body, refusing a status outside 200 to 299 and a body over limit bytes.
func fetchJSON(client *http.Client, address string, limit int64) (any, error) {
	return fetchJSONContext(context.Background(), client, address, limit)
}

// fetchJSONContext is fetchJSON with a context that can end the request.
func fetchJSONContext(ctx context.Context, client *http.Client, address string, limit int64) (any, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, refused("could not fetch %s: %v", address, err)
	}
	request.Header.Set("User-Agent", userAgent)
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return nil, &feedError{message: fmt.Sprintf("could not fetch %s: %v", address, err), unreached: true}
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return nil, &feedError{message: fmt.Sprintf("%s answered HTTP %d", address, response.StatusCode),
			status: response.StatusCode}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, &feedError{message: fmt.Sprintf("could not fetch %s: %v", address, err), unreached: true}
	}
	if int64(len(body)) > limit {
		return nil, refused("%s sent more than %d bytes", address, limit)
	}
	doc, err := decodeJSON(body)
	if err != nil {
		return nil, refused("%s sent invalid JSON: %v", address, err)
	}
	return doc, nil
}
