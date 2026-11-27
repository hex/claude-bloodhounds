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

// fetchError is a feed that could not be fetched or that sent something other than JSON within its size limit. Its
// message becomes the feed's error in findings.json and the report.
type fetchError struct {
	message string
}

func (e *fetchError) Error() string { return e.message }

// fetchJSON fetches address and parses its body, refusing a status outside 200 to 299 and a body over limit bytes.
func fetchJSON(client *http.Client, address string, limit int64) (any, error) {
	request, err := http.NewRequest(http.MethodGet, address, nil)
	if err != nil {
		return nil, &fetchError{fmt.Sprintf("could not fetch %s: %v", address, err)}
	}
	request.Header.Set("User-Agent", userAgent)
	request.Header.Set("Accept", "application/json")
	response, err := client.Do(request)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return nil, &fetchError{fmt.Sprintf("could not fetch %s: %v", address, err)}
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || response.StatusCode > 299 {
		return nil, &fetchError{fmt.Sprintf("%s answered HTTP %d", address, response.StatusCode)}
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, &fetchError{fmt.Sprintf("could not fetch %s: %v", address, err)}
	}
	if int64(len(body)) > limit {
		return nil, &fetchError{fmt.Sprintf("%s sent more than %d bytes", address, limit)}
	}
	// Numbers stay decimal text, so a number too large for a float is one bad value, not a failed parse.
	var doc any
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	if err := decoder.Decode(&doc); err != nil {
		return nil, &fetchError{fmt.Sprintf("%s sent invalid JSON: %v", address, err)}
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, &fetchError{fmt.Sprintf("%s sent invalid JSON: more than one value", address)}
	}
	return doc, nil
}
