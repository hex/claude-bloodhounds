// ABOUTME: Refreshes the KEV catalog, EPSS scores and Zero Wire feed for a scan, and says how each one stands: fresh,
// ABOUTME: stale with the age of the cache in use, or unavailable. Caches are checked again on every read, as if just fetched.
package feeds

import (
	"errors"
	"fmt"
	"os"
	"time"

	"claude-bloodhounds/internal/snapshot"
	"claude-bloodhounds/internal/store"
)

// The states a feed can be in after a scan's refresh.
const (
	Fresh       = "fresh"
	Stale       = "stale"
	Unavailable = "unavailable"
	NotNeeded   = "not-needed"
)

// Status is how a feed stands after the refresh: its state, when the data in use was fetched (nil with none), and why
// the last fetch failed (nil when it did not). Only this package builds one, so a fresh feed has a fetch time and no
// error, a stale one both, and an unavailable one an error and no fetch time.
type Status struct {
	state     string
	fetchedAt *string
	fetchErr  *string
}

func fresh(fetchedAt string) Status {
	return Status{state: Fresh, fetchedAt: &fetchedAt}
}

func stale(fetchedAt, why string) Status {
	return Status{state: Stale, fetchedAt: &fetchedAt, fetchErr: &why}
}

func unavailable(why string) Status {
	return Status{state: Unavailable, fetchErr: &why}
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

// cached is a feed's cache that passed its checks, with its fetched_at as the file writes it and as a moment.
type cached[T any] struct {
	value     T
	fetchedAt string
	fetched   time.Time
}

// readCache reads the cache name in the data folder and checks it again with parse, as if just fetched; its fetched_at
// must be a moment no later than now. It returns nil when there is no cache, and nil with why when the cache is
// malformed, for the feed's error. A file that holds null counts as no cache, as it did for the Python. Failing to read
// the file for any reason but its absence is an error.
func readCache[T any](dataDir, name string, parse func(map[string]any) (T, error), now time.Time) (*cached[T], string, error) {
	path := store.Join(dataDir, name)
	body, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", fmt.Errorf("cannot read %s: %w", path, err)
	}
	malformed := func(why string) (*cached[T], string, error) {
		return nil, fmt.Sprintf("the cache %s is malformed: %s", name, why), nil
	}
	doc, err := decodeJSON(body)
	if err != nil {
		return malformed("it is not valid JSON")
	}
	if doc == nil {
		return nil, "", nil
	}
	fields, isObject := doc.(map[string]any)
	if !isObject {
		return malformed("it is not an object")
	}
	stamp, isText := fields["fetched_at"].(string)
	if !isText {
		return malformed("it has an invalid fetched_at")
	}
	fetched, err := snapshot.ParseTime(stamp)
	if err != nil {
		return malformed("it has an invalid fetched_at")
	}
	if fetched.After(now) {
		return malformed("it has a fetched_at after the scan")
	}
	value, err := parse(fields)
	var bad *feedError
	if errors.As(err, &bad) {
		return malformed(bad.message)
	}
	if err != nil {
		return nil, "", err
	}
	return &cached[T]{value: value, fetchedAt: stamp, fetched: fetched}, "", nil
}

// failure is why a feed is unavailable: the failed fetch, and why its cache could not stand in when it was malformed.
func failure(fetchErr, cacheErr string) string {
	if cacheErr == "" {
		return fetchErr
	}
	return fetchErr + "; " + cacheErr
}

// formatTime writes a moment as the caches write fetched_at.
func formatTime(moment time.Time) string {
	return moment.UTC().Format(snapshot.TimeFormat)
}

// RefuseZeroWireCache returns an error naming the Zero Wire cache when it exists in the data folder, since this build
// cannot read it. A scan calls it before it collects, so the refresh that follows has no cache to fall back on.
func RefuseZeroWireCache(dataDir string) error {
	path := store.Join(dataDir, "zero_wire.json")
	_, err := os.Stat(path)
	switch {
	case err == nil:
		return fmt.Errorf("this build cannot read the feed cache %s yet, so the scan stops", path)
	case !errors.Is(err, os.ErrNotExist):
		return fmt.Errorf("cannot read %s: %w", path, err)
	}
	return nil
}

// RefreshZeroWire fetches the Zero Wire feed with no cache to fall back on: a failed fetch makes it unavailable, and an
// answer, which this build cannot read, stops the scan rather than calling the feed unavailable when it is not.
func RefreshZeroWire(endpoints Endpoints) (Status, error) {
	_, err := fetchJSON(endpoints.Client, endpoints.ZeroWire, zeroWireLimit)
	var failed *feedError
	if errors.As(err, &failed) {
		return unavailable(failed.message), nil
	}
	if err != nil {
		return Status{}, err
	}
	return Status{}, fmt.Errorf("this build cannot read the Zero Wire feed that %s sent yet, so the scan stops",
		endpoints.ZeroWire)
}
