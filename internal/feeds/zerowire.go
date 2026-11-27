// ABOUTME: Cloudflare Radar's Zero Wire briefings: fetched at most every 20 hours, checked briefing by briefing, and
// ABOUTME: cached in zero_wire.json with each one's slug, title, CVE ids, tags and review date, never its prose.
package feeds

import (
	"errors"
	"fmt"
	"regexp"
	"time"
	"unicode/utf8"

	"claude-bloodhounds/internal/pyvalue"
	"claude-bloodhounds/internal/store"
)

const (
	// zeroWireMaxAge is how old a cached feed may be before a scan fetches the feed again.
	zeroWireMaxAge = 20 * time.Hour
	// ZeroWirePage is the start of each briefing's page: the feed's url for an item must be this followed by its slug.
	ZeroWirePage         = "https://radar.cloudflare.com/zero-wire/"
	zeroWireMaxBriefings = 200
	zeroWireMaxCVEs      = 100
	zeroWireMaxSlug      = 120
	zeroWireMaxTags      = 40
	zeroWireTitleLimit   = 200
	zeroWireTagLimit     = 60
)

// slugPattern is a slug of lower-case ASCII letters and digits in runs joined by single hyphens, with nothing after it.
var slugPattern = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)

// Briefing is a Zero Wire briefing with the fields the analysis uses.
type Briefing struct {
	Slug         string   `json:"slug"`
	Title        string   `json:"title"`
	CVEs         []string `json:"cves"`
	Tags         []string `json:"tags"`
	LastReviewed string   `json:"last_reviewed"`
}

// ZeroWire is how the Zero Wire feed stands after a scan's refresh, and the briefings in use, which are nil when the
// feed is unavailable.
type ZeroWire struct {
	Status
	Briefings []Briefing
}

// zeroWireFile is zero_wire.json.
type zeroWireFile struct {
	FetchedAt string     `json:"fetched_at"`
	Briefings []Briefing `json:"briefings"`
}

// shortText is value with the whitespace around it stripped as Python's str.strip() strips it, when value is text with
// no hidden characters and 1 to limit characters once stripped, and false otherwise.
func shortText(value any, limit int) (string, bool) {
	text, isText := value.(string)
	if !isText || HidesCharacters(text) {
		return "", false
	}
	text = pyvalue.Strip(text)
	length := utf8.RuneCountInString(text)
	return text, length > 0 && length <= limit
}

// parseZeroWire keeps each briefing's slug, title, CVE ids, tags and review date: never its prose, which Claude would
// read in findings.json. One malformed briefing rejects the whole feed.
func parseZeroWire(doc any) ([]Briefing, error) {
	fields, isObject := doc.(map[string]any)
	items, isList := fields["items"].([]any)
	if !isObject || !isList {
		return nil, refused("the Zero Wire feed has no items list")
	}
	if len(items) == 0 {
		return nil, refused("the Zero Wire feed has no briefings")
	}
	if len(items) > zeroWireMaxBriefings {
		return nil, refused("the Zero Wire feed has more than %d briefings", zeroWireMaxBriefings)
	}
	briefings := []Briefing{}
	seen := map[string]bool{}
	for index, raw := range items {
		item, _ := raw.(map[string]any)
		extra, isObject := item["_zero_wire"].(map[string]any)
		if !isObject {
			return nil, refused("Zero Wire item %d has no _zero_wire object", index)
		}
		slug, isText := extra["slug"].(string)
		if !isText || len(slug) > zeroWireMaxSlug || !slugPattern.MatchString(slug) {
			return nil, refused("Zero Wire item %d has an invalid slug", index)
		}
		name := fmt.Sprintf("Zero Wire item %d (%s)", index, slug)
		if seen[slug] {
			return nil, refused("%s repeats a slug", name)
		}
		seen[slug] = true
		if address, isText := item["url"].(string); !isText || address != ZeroWirePage+slug {
			return nil, refused("%s has a url other than %s", name, ZeroWirePage+slug)
		}
		title, ok := shortText(item["title"], zeroWireTitleLimit)
		if !ok {
			return nil, refused("%s has an invalid title", name)
		}
		rawCVEs, isList := extra["cves"].([]any)
		if !isList {
			return nil, refused("%s has an invalid CVE id", name)
		}
		cves := []string{}
		for _, value := range rawCVEs {
			cve, isText := value.(string)
			if !isText || !cveID.MatchString(cve) {
				return nil, refused("%s has an invalid CVE id", name)
			}
			cves = append(cves, cve)
		}
		if len(cves) > zeroWireMaxCVEs {
			return nil, refused("%s has more than %d CVE ids", name, zeroWireMaxCVEs)
		}
		rawTags, isList := item["tags"].([]any)
		if !isList || len(rawTags) > zeroWireMaxTags {
			return nil, refused("%s has an invalid tag list", name)
		}
		tags := []string{}
		for _, value := range rawTags {
			tag, ok := shortText(value, zeroWireTagLimit)
			if !ok {
				return nil, refused("%s has an invalid tag", name)
			}
			tags = append(tags, tag)
		}
		reviewed, isText := extra["last_reviewed"].(string)
		if !isText || !isDate(reviewed) {
			return nil, refused("%s has an invalid last_reviewed", name)
		}
		briefings = append(briefings, Briefing{Slug: slug, Title: title, CVEs: cves, Tags: tags, LastReviewed: reviewed})
	}
	return briefings, nil
}

// zeroWireCache checks zero_wire.json's briefings as parseZeroWire checks a fetched feed, by putting them back in the
// feed's shape.
func zeroWireCache(fields map[string]any) ([]Briefing, error) {
	cached, isList := fields["briefings"].([]any)
	if !isList {
		return nil, refused("it has no briefings list")
	}
	items := []any{}
	for _, value := range cached {
		b, isObject := value.(map[string]any)
		if !isObject {
			return nil, refused("it has no briefings list")
		}
		// A slug that is not text fails its own check before the url is compared.
		slug, _ := b["slug"].(string)
		items = append(items, map[string]any{"url": ZeroWirePage + slug, "title": b["title"], "tags": b["tags"],
			"_zero_wire": map[string]any{"slug": b["slug"], "cves": b["cves"], "last_reviewed": b["last_reviewed"]}})
	}
	return parseZeroWire(map[string]any{"items": items})
}

// RefreshZeroWire uses the cached feed while it is younger than 20 hours, and fetches it otherwise. A feed that could not
// be fetched or was rejected leaves the cache in use, stale; with no usable cache the feed is unavailable.
func RefreshZeroWire(dataDir string, now time.Time, endpoints Endpoints) (ZeroWire, error) {
	cache, cacheErr, err := readCache(dataDir, "zero_wire.json", zeroWireCache, now)
	if err != nil {
		return ZeroWire{}, err
	}
	if cache != nil && now.Sub(cache.fetched) < zeroWireMaxAge {
		return ZeroWire{Status: fresh(cache.fetchedAt), Briefings: cache.value}, nil
	}
	briefings, err := fetchZeroWire(endpoints)
	var failed *feedError
	switch {
	case errors.As(err, &failed) && cache != nil:
		return ZeroWire{Status: stale(cache.fetchedAt, failed.message), Briefings: cache.value}, nil
	case errors.As(err, &failed):
		return ZeroWire{Status: unavailable(failure(failed.message, cacheErr))}, nil
	case err != nil:
		return ZeroWire{}, err
	}
	written := zeroWireFile{FetchedAt: formatTime(now), Briefings: briefings}
	if err := store.WriteJSON(store.Join(dataDir, "zero_wire.json"), written); err != nil {
		return ZeroWire{}, err
	}
	return ZeroWire{Status: fresh(written.FetchedAt), Briefings: briefings}, nil
}

func fetchZeroWire(endpoints Endpoints) ([]Briefing, error) {
	doc, err := fetchJSON(endpoints.Client, endpoints.ZeroWire, zeroWireLimit)
	if err != nil {
		return nil, err
	}
	return parseZeroWire(doc)
}
