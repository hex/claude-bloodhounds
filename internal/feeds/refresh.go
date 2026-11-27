// ABOUTME: Refreshes the KEV catalog, EPSS scores and Zero Wire feed for a scan, and says how each one stands.
// ABOUTME: This build fetches each feed but cannot yet read a feed's answer or cache, and stops the scan when it meets one.
package feeds

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"

	"claude-bloodhounds/internal/store"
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
// the last fetch failed (nil when it did not). Only this package builds one, through unavailable for an unavailable
// feed, so an unavailable feed always says why.
type Status struct {
	state     string
	fetchedAt *string
	fetchErr  *string
}

func unavailable(message string) Status {
	return Status{state: Unavailable, fetchErr: &message}
}

// State is fresh, stale, unavailable or not-needed.
func (s Status) State() string { return s.state }

// FetchedAt is when the data in use was fetched, or nil when there is none.
func (s Status) FetchedAt() *string { return s.fetchedAt }

// FetchError is why the last fetch failed, or nil when it did not.
func (s Status) FetchError() *string { return s.fetchErr }

// UnavailableBecause is why the feed is unavailable, and false when it is not.
func (s Status) UnavailableBecause() (string, bool) {
	if s.state != Unavailable {
		return "", false
	}
	return *s.fetchErr, true
}

// unreadable stops the scan at a feed answer or a cache this build cannot read yet, rather than calling the feed
// unavailable when it is not.
func unreadable(what string) error {
	return fmt.Errorf("this build cannot read %s yet, so the scan stops", what)
}

// RefuseCaches returns an error naming the first of the KEV, EPSS and Zero Wire caches that exists in the data folder,
// since this build cannot read them. A scan calls it before it collects, so the refresh that follows has no cache to
// fall back on.
func RefuseCaches(dataDir string) error {
	for _, name := range []string{"kev.json", "epss.json", "zero_wire.json"} {
		path := store.Join(dataDir, name)
		_, err := os.Stat(path)
		switch {
		case err == nil:
			return unreadable("the feed cache " + path)
		case !errors.Is(err, os.ErrNotExist):
			return fmt.Errorf("cannot read %s: %w", path, err)
		}
	}
	return nil
}

// refresh fetches one feed with no cache to fall back on: a failed fetch makes it unavailable.
func refresh(endpoints Endpoints, address string, limit int64, what string) (Status, error) {
	if _, err := fetchJSON(endpoints.Client, address, limit); err != nil {
		var failed *fetchError
		if !errors.As(err, &failed) {
			return Status{}, err
		}
		return unavailable(failed.message), nil
	}
	return Status{}, unreadable(what + " that " + address + " sent")
}

// RefreshKEV fetches the KEV catalog.
func RefreshKEV(endpoints Endpoints) (Status, error) {
	return refresh(endpoints, endpoints.KEV, kevLimit, "the KEV catalog")
}

// RefreshZeroWire fetches the Zero Wire feed.
func RefreshZeroWire(endpoints Endpoints) (Status, error) {
	return refresh(endpoints, endpoints.ZeroWire, zeroWireLimit, "the Zero Wire feed")
}

// RefreshEPSS fetches the EPSS scores of the first 100 CVE ids in sorted order, the first request of a full refresh; this
// build stops at any answer, so it sends no other. With no CVE ids none are needed.
func RefreshEPSS(endpoints Endpoints, cves []string) (Status, error) {
	if len(cves) == 0 {
		return Status{state: NotNeeded}, nil
	}
	wanted := slices.Sorted(slices.Values(cves))
	batch := wanted[:min(epssBatch, len(wanted))]
	address := endpoints.EPSS + "?cve=" + strings.Join(batch, ",")
	return refresh(endpoints, address, epssLimit, "the EPSS scores")
}
