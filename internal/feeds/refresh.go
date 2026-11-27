// ABOUTME: Refreshes the KEV catalog, EPSS scores and Zero Wire feed for a scan, and says how each one stands.
// ABOUTME: This build fetches each feed but cannot yet read a feed's answer or cache, and stops the scan when it meets one.
package feeds

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// The states a feed can be in after a scan's refresh.
const (
	Fresh       = "fresh"
	Stale       = "stale"
	Unavailable = "unavailable"
	NotNeeded   = "not-needed"
)

// epssBatch is how many CVE ids one EPSS request asks for.
const epssBatch = 100

// Status is how a feed stands after the refresh: its state, when the data in use was fetched (nil with none), and why
// the last fetch failed (nil when it did not).
type Status struct {
	State     string
	FetchedAt *string
	Error     *string
}

// unreadable stops the scan at a feed answer or a cache this build cannot read yet, rather than calling the feed
// unavailable when it is not.
func unreadable(what string) error {
	return fmt.Errorf("this build cannot read %s yet, so the scan stops", what)
}

// noCache returns an error when the feed's cache exists, since this build cannot read it.
func noCache(dataDir, name string) error {
	path := filepath.Join(dataDir, name)
	_, err := os.Stat(path)
	switch {
	case err == nil:
		return unreadable("the feed cache " + path)
	case errors.Is(err, os.ErrNotExist):
		return nil
	}
	return fmt.Errorf("cannot read %s: %w", path, err)
}

// refresh fetches one feed with no cache to fall back on: a failed fetch makes it unavailable.
func refresh(endpoints Endpoints, dataDir, cache, address string, limit int64, what string) (Status, error) {
	if err := noCache(dataDir, cache); err != nil {
		return Status{}, err
	}
	if _, err := fetchJSON(endpoints.Client, address, limit); err != nil {
		var failed *fetchError
		if !errors.As(err, &failed) {
			return Status{}, err
		}
		message := failed.message
		return Status{State: Unavailable, Error: &message}, nil
	}
	return Status{}, unreadable(what + " that " + address + " sent")
}

// RefreshKEV fetches the KEV catalog.
func RefreshKEV(endpoints Endpoints, dataDir string) (Status, error) {
	return refresh(endpoints, dataDir, "kev.json", endpoints.KEV, kevLimit, "the KEV catalog")
}

// RefreshZeroWire fetches the Zero Wire feed.
func RefreshZeroWire(endpoints Endpoints, dataDir string) (Status, error) {
	return refresh(endpoints, dataDir, "zero_wire.json", endpoints.ZeroWire, zeroWireLimit, "the Zero Wire feed")
}

// RefreshEPSS fetches the EPSS scores of the CVE ids, 100 to a request in sorted order; with no CVE ids none are needed.
func RefreshEPSS(endpoints Endpoints, dataDir string, cves []string) (Status, error) {
	if len(cves) == 0 {
		return Status{State: NotNeeded}, nil
	}
	wanted := slices.Sorted(slices.Values(cves))
	batch := wanted[:min(epssBatch, len(wanted))]
	address := endpoints.EPSS + "?cve=" + strings.Join(batch, ",")
	return refresh(endpoints, dataDir, "epss.json", address, epssLimit, "the EPSS scores")
}
