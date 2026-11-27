// ABOUTME: Fetches one feed as JSON: a bounded body, a 30 s limit, and errors that name the URL and what failed.
// ABOUTME: The client is the caller's, so tests answer through a transport and open no socket.
package feeds

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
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
)

// Endpoints are the three feed URLs and the HTTP client that fetches them.
type Endpoints struct {
	KEV      string
	EPSS     string
	ZeroWire string
	Client   *http.Client
}

// DefaultEndpoints are CISA's KEV catalog, FIRST's EPSS API and Cloudflare Radar's Zero Wire feed, fetched by a client
// that gives up after 30 s.
func DefaultEndpoints() Endpoints {
	return Endpoints{
		KEV:      "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
		EPSS:     "https://api.first.org/data/v1/epss",
		ZeroWire: "https://radar.cloudflare.com/zero-wire/feed?format=json",
		Client:   &http.Client{Timeout: timeout},
	}
}

// feedError is a feed that could not be fetched, or an answer or cache that is not the shape it should be. Its message
// becomes the feed's error in findings.json and the report.
type feedError struct {
	message string
}

func (e *feedError) Error() string { return e.message }

func refused(format string, args ...any) error {
	return &feedError{fmt.Sprintf(format, args...)}
}

// decodeJSON reads body as Python's json module reads a document: UTF-8 text holding one value with only whitespace
// around it. Numbers stay decimal text, so a number too large for a float is one bad value, not a failed parse.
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
	request, err := http.NewRequest(http.MethodGet, address, nil)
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
		return nil, refused("could not fetch %s: %v", address, err)
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return nil, refused("%s answered HTTP %d", address, response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, refused("could not fetch %s: %v", address, err)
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
