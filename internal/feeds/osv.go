// ABOUTME: OSV's records for the CVE ids of the Zero Wire briefings that name a formula here: each CVE's record, then the
// ABOUTME: Bitnami record its aliases name for a package, cached by id in osv.json and reused for 20 hours.
package feeds

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"claude-bloodhounds/internal/snapshot"
	"claude-bloodhounds/internal/store"
)

const (
	// osvMaxAge is how old a cached record may be before a lookup fetches it again.
	osvMaxAge = 20 * time.Hour
	// OSVMaxCVEs is how many CVE ids one scan looks up; the rest are over the limit.
	OSVMaxCVEs = 30
	// osvDeadline bounds every OSV request of one scan together.
	osvDeadline = 60 * time.Second
)

// osvPackageName is a package name that may go into a Bitnami id, and so into a URL path: no slash, no leading dot.
var osvPackageName = regexp.MustCompile(`^[a-z0-9][a-z0-9+._-]*$`)

// osvID is an id the scan looks up: a CVE id, or a Bitnami id of a package name and a CVE's year and number.
var osvID = regexp.MustCompile(`^(CVE|BIT-[a-z0-9][a-z0-9+._-]*)-[0-9]{4}-[0-9]+$`)

// The outcomes of looking up one CVE id for one package name.
const (
	// OSVFound is a Bitnami record for the package that lists the CVE.
	OSVFound = "found"
	// OSVNoRecord is OSV knowing no such record: the CVE is unknown to it, or its aliases name no Bitnami id for the package.
	OSVNoRecord = "no-record"
	// OSVUnavailable is a lookup that failed with no cached record standing in, or that OSV answered with HTTP 404 on a
	// Bitnami id or a Bitnami record that no longer lists the CVE.
	OSVUnavailable = "unavailable"
	// OSVOverLimit is a CVE past the first OSVMaxCVEs of the scan, never looked up.
	OSVOverLimit = "over-limit"
)

// OSVLookup is a CVE id and the Bitnami package names to look it up for.
type OSVLookup struct {
	CVE        string
	Candidates []string
}

// OSVKey names one lookup's result: a CVE id and a package name.
type OSVKey struct {
	CVE       string
	Candidate string
}

// OSVResult is a lookup's outcome, the Bitnami record when it is OSVFound, and StandIn: when the oldest record behind
// the result was fetched, if a cached record older than 20 hours stood in for a failed fetch, nil otherwise.
type OSVResult struct {
	Outcome string
	Record  *OSVRecord
	StandIn *string
}

// OSV is how the lookups stood (fresh, stale when a cached record stood in for a failed fetch, unavailable when a lookup
// failed with none, or not-needed), each lookup's result, and StandIn: when the oldest record that stood in for a failed
// fetch was fetched, nil when none did. Status keeps no fetch time once a lookup is unavailable, so StandIn gives the
// age of the old records the other lookups used. CacheError is why osv.json was malformed, whatever the lookups did.
type OSV struct {
	Status
	Results    map[OSVKey]OSVResult
	StandIn    *string
	CacheError *string
}

// OSVRecord is what a check reads of an OSV record, in the OSV schema's shape: Aliases holds its aliases and upstream
// ids together. Nothing in it is judged here beyond its JSON types; the check decides whether it can be read.
type OSVRecord struct {
	ID        string        `json:"id"`
	Aliases   []string      `json:"aliases"`
	Withdrawn string        `json:"withdrawn,omitempty"`
	Affected  []OSVAffected `json:"affected"`
}

// OSVAffected is one package a record covers, the versions it lists, and its ranges.
type OSVAffected struct {
	Package  OSVPackage `json:"package"`
	Versions []string   `json:"versions,omitempty"`
	Ranges   []OSVRange `json:"ranges"`
}

// OSVPackage is a package by ecosystem and name, empty when the record names none.
type OSVPackage struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
}

// OSVRange is a range of a type, and its events in order, each an object of event kind to version.
type OSVRange struct {
	Type   string              `json:"type"`
	Events []map[string]string `json:"events"`
}

// osvEntry is one record of osv.json, with when it was fetched.
type osvEntry struct {
	FetchedAt string     `json:"fetched_at"`
	Record    *OSVRecord `json:"record"`
	fetched   time.Time
}

// osvFile is osv.json.
type osvFile struct {
	Records map[string]osvEntry `json:"records"`
}

// textList reads value as a list of text, absent reading as empty.
func textList(value any, present bool) ([]string, bool) {
	if !present {
		return []string{}, true
	}
	items, isList := value.([]any)
	if !isList {
		return nil, false
	}
	texts := []string{}
	for _, item := range items {
		text, isText := item.(string)
		if !isText {
			return nil, false
		}
		texts = append(texts, text)
	}
	return texts, true
}

// parseOSVRecord reads the fields a check needs of the OSV record id, refusing a record under another id with the words
// another. A field the record leaves out reads as empty; a field of the wrong JSON type refuses the record. Its errors
// name only id, which the scan checked, never the id the record holds.
func parseOSVRecord(doc any, id, another string) (*OSVRecord, error) {
	fields, isObject := doc.(map[string]any)
	held, isText := fields["id"].(string)
	switch {
	case !isObject || !isText:
		return nil, refused("OSV sent a record with no id")
	case held != id:
		return nil, refused("%s", another)
	}
	bad := func(what string) error { return refused("OSV's record %s has %s", id, what) }
	record := &OSVRecord{ID: id}
	aliases, hasAliases := fields["aliases"]
	upstream, hasUpstream := fields["upstream"]
	named, ok := textList(aliases, hasAliases)
	if !ok {
		return nil, bad("no aliases list")
	}
	above, ok := textList(upstream, hasUpstream)
	if !ok {
		return nil, bad("no upstream list")
	}
	record.Aliases = append(named, above...)
	if withdrawn, present := fields["withdrawn"]; present {
		if record.Withdrawn, isText = withdrawn.(string); !isText {
			return nil, bad("a withdrawn that is not text")
		}
	}
	affected, present := fields["affected"]
	entries, isList := affected.([]any)
	if present && !isList {
		return nil, bad("no affected list")
	}
	record.Affected = []OSVAffected{}
	for _, raw := range entries {
		entry, isObject := raw.(map[string]any)
		if !isObject {
			return nil, bad("an affected entry that is not an object")
		}
		var item OSVAffected
		if pkg, present := entry["package"]; present {
			fields, isObject := pkg.(map[string]any)
			ecosystem, isEcosystem := fields["ecosystem"].(string)
			name, isName := fields["name"].(string)
			if !isObject || !isEcosystem || !isName {
				return nil, bad("a package with no ecosystem or name")
			}
			item.Package = OSVPackage{Ecosystem: ecosystem, Name: name}
		}
		versions, hasVersions := entry["versions"]
		if item.Versions, ok = textList(versions, hasVersions); !ok {
			return nil, bad("a versions list that is not text")
		}
		if len(item.Versions) == 0 {
			item.Versions = nil
		}
		ranges, hasRanges := entry["ranges"]
		rangeList, isList := ranges.([]any)
		if hasRanges && !isList {
			return nil, bad("a ranges list that is not a list")
		}
		item.Ranges = []OSVRange{}
		for _, rawRange := range rangeList {
			fields, isObject := rawRange.(map[string]any)
			kind, isKind := fields["type"].(string)
			events, isEvents := fields["events"].([]any)
			if !isObject || !isKind || !isEvents {
				return nil, bad("a range with no type or events")
			}
			parsed := OSVRange{Type: kind, Events: []map[string]string{}}
			for _, rawEvent := range events {
				event, isObject := rawEvent.(map[string]any)
				if !isObject {
					return nil, bad("an event that is not an object")
				}
				texts := map[string]string{}
				for key, value := range event {
					if texts[key], isText = value.(string); !isText {
						return nil, bad("an event that is not text")
					}
				}
				parsed.Events = append(parsed.Events, texts)
			}
			item.Ranges = append(item.Ranges, parsed)
		}
		record.Affected = append(record.Affected, item)
	}
	return record, nil
}

// readOSVCache reads osv.json's records by id, each checked again as if just fetched; none when there is no file, and
// none with why when it is malformed. Failing to read the file for any reason but its absence is an error.
func readOSVCache(dataDir string, now time.Time) (map[string]osvEntry, string, error) {
	path := store.Join(dataDir, "osv.json")
	body, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return map[string]osvEntry{}, "", nil
	}
	if err != nil {
		return nil, "", fmt.Errorf("cannot read %s: %w", path, err)
	}
	malformed := func(why string) (map[string]osvEntry, string, error) {
		return map[string]osvEntry{}, "the cache osv.json is malformed: " + why, nil
	}
	doc, err := decodeJSON(body)
	if err != nil {
		return malformed("it is not valid JSON")
	}
	fields, _ := doc.(map[string]any)
	records, isObject := fields["records"].(map[string]any)
	if !isObject {
		return malformed("it has no records object")
	}
	entries := map[string]osvEntry{}
	for _, id := range slices.Sorted(maps.Keys(records)) {
		if !osvID.MatchString(id) {
			return malformed("a record has an id that is neither a CVE id nor a Bitnami id")
		}
		entry, isObject := records[id].(map[string]any)
		if !isObject {
			return malformed(fmt.Sprintf("the record %s is not an object", id))
		}
		stamp, _ := entry["fetched_at"].(string)
		fetched, err := snapshot.ParseTime(stamp)
		if err != nil {
			return malformed(fmt.Sprintf("the record %s has an invalid fetched_at", id))
		}
		if fetched.After(now) {
			return malformed(fmt.Sprintf("the record %s has a fetched_at after the scan", id))
		}
		record, err := parseOSVRecord(entry["record"], id, fmt.Sprintf("the record %s holds a record of another id", id))
		var bad *feedError
		if errors.As(err, &bad) {
			return malformed(bad.message)
		}
		if err != nil {
			return nil, "", err
		}
		entries[id] = osvEntry{FetchedAt: stamp, Record: record, fetched: fetched}
	}
	return entries, "", nil
}

// LookupOSV looks up each CVE id for its package names, the first OSVMaxCVEs of them, within one 60 s deadline. A CVE's
// record names the Bitnami ids among its aliases; only the id BIT-<name>-<the CVE's year and number> is fetched, and only
// for a name that may go into a URL. A record is used from osv.json while it is younger than 20 hours, and an older one
// when its fetch fails: no answer, an HTTP error, or an answer the check cannot read. Only a definite answer about the
// record sets it aside: HTTP 404 on that id, or a fetched record that no longer lists the CVE (a fetched record that no
// longer counts, such as a withdrawn one, replaces it). A failure to connect ends every lookup after it. osv.json keeps
// the records this scan used.
func LookupOSV(dataDir string, lookups []OSVLookup, now time.Time, endpoints Endpoints) (OSV, error) {
	ctx, cancel := context.WithTimeout(context.Background(), osvDeadline)
	defer cancel()
	return lookupOSV(ctx, dataDir, lookups, now, endpoints)
}

func lookupOSV(ctx context.Context, dataDir string, lookups []OSVLookup, now time.Time, endpoints Endpoints) (OSV, error) {
	results := map[OSVKey]OSVResult{}
	if len(lookups) == 0 {
		return OSV{Status: Status{state: NotNeeded}, Results: results}, nil
	}
	cache, cacheErr, err := readOSVCache(dataDir, now)
	if err != nil {
		return OSV{}, err
	}
	used := map[string]osvEntry{}
	var failures []string
	var staleSince *osvEntry
	unreached := false
	// get is the record id, which must list lists when that is not empty, as fresh from the cache, fetched, or stale from
	// the cache when the fetch fails, with that stale entry; or why there is none. A definite answer about the record, a
	// 404 on id or a fetched record that does not list lists, sets the cached record aside.
	get := func(id, lists string) (*OSVRecord, string, *osvEntry, error) {
		listing := func(record *OSVRecord) bool { return lists == "" || slices.Contains(record.Aliases, lists) }
		entry, cached := cache[id]
		cached = cached && listing(entry.Record)
		if cached && now.Sub(entry.fetched) < osvMaxAge {
			used[id] = entry
			return entry.Record, OSVFound, nil, nil
		}
		if !unreached {
			record, err := fetchOSV(ctx, endpoints, id)
			var failed *feedError
			switch {
			case err == nil && listing(record):
				used[id] = osvEntry{FetchedAt: formatTime(now), Record: record, fetched: now}
				return record, OSVFound, nil, nil
			case err == nil:
				failures = append(failures, fmt.Sprintf("OSV's record %s does not list %s", id, lists))
				return nil, OSVUnavailable, nil, nil
			case !errors.As(err, &failed):
				return nil, "", nil, err
			case failed.status == 404 && lists == "":
				return nil, OSVNoRecord, nil, nil
			}
			unreached = failed.unreached
			failures = append(failures, failed.message)
			if failed.status == 404 {
				return nil, OSVUnavailable, nil, nil
			}
		}
		if cached {
			used[id] = entry
			staleSince = older(staleSince, &entry)
			return entry.Record, OSVFound, &entry, nil
		}
		return nil, OSVUnavailable, nil, nil
	}
	unavailable := false
	for i, lookup := range lookups {
		if i >= OSVMaxCVEs {
			for _, name := range lookup.Candidates {
				results[OSVKey{lookup.CVE, name}] = OSVResult{Outcome: OSVOverLimit}
			}
			continue
		}
		cveRecord, outcome, cveStandIn, err := get(lookup.CVE, "")
		if err != nil {
			return OSV{}, err
		}
		for _, name := range lookup.Candidates {
			key := OSVKey{lookup.CVE, name}
			alias := "BIT-" + name + "-" + strings.TrimPrefix(lookup.CVE, "CVE-")
			switch {
			case outcome != OSVFound:
				results[key] = OSVResult{Outcome: outcome}
			case !osvPackageName.MatchString(name) || !slices.Contains(cveRecord.Aliases, alias):
				results[key] = OSVResult{Outcome: OSVNoRecord}
			default:
				record, found, standIn, err := get(alias, lookup.CVE)
				if err != nil {
					return OSV{}, err
				}
				result := OSVResult{Outcome: found, Record: record}
				if standIn = older(cveStandIn, standIn); standIn != nil && found == OSVFound {
					result.StandIn = &standIn.FetchedAt
				}
				results[key] = result
			}
			unavailable = unavailable || results[key].Outcome == OSVUnavailable
		}
	}
	if err := store.WriteJSON(store.Join(dataDir, "osv.json"), osvFile{Records: used}); err != nil {
		return OSV{}, err
	}
	var status Status
	switch {
	case unavailable:
		status = unavailableStatus(failure(failures[0], cacheErr), len(failures))
	case len(failures) > 0:
		status = stale(staleSince.FetchedAt, failures[0])
	default:
		status = fresh(oldestFetch(used, now))
	}
	osv := OSV{Status: status, Results: results}
	if staleSince != nil {
		osv.StandIn = &staleSince.FetchedAt
	}
	if cacheErr != "" {
		osv.CacheError = &cacheErr
	}
	return osv, nil
}

// older is whichever of two cached entries was fetched first, either being nil when there is none.
func older(a, b *osvEntry) *osvEntry {
	if a == nil || b != nil && b.fetched.Before(a.fetched) {
		return b
	}
	return a
}

// unavailableStatus is the first failure's message, with how many other lookups failed when any did.
func unavailableStatus(first string, failures int) Status {
	if failures > 1 {
		first += fmt.Sprintf(" (and %d more failed lookups)", failures-1)
	}
	return unavailable(first)
}

// oldestFetch is when the oldest record in use was fetched, or now when no record is in use.
func oldestFetch(used map[string]osvEntry, now time.Time) string {
	oldest := now
	for _, entry := range used {
		if entry.fetched.Before(oldest) {
			oldest = entry.fetched
		}
	}
	return formatTime(oldest)
}

// fetchOSV fetches the record id, which must come back under that id.
func fetchOSV(ctx context.Context, endpoints Endpoints, id string) (*OSVRecord, error) {
	doc, err := fetchJSONContext(ctx, endpoints.Client, endpoints.OSV+url.PathEscape(id), osvLimit)
	if err != nil {
		return nil, err
	}
	return parseOSVRecord(doc, id, fmt.Sprintf("OSV answered %s with a record of another id", id))
}
