// ABOUTME: CISA's KEV catalog: fetched at most every 20 hours, checked entry by entry, and cached in kev.json. An
// ABOUTME: entry whose text hides characters is left out and named; a malformed id or date rejects the whole catalog.
package feeds

import (
	"errors"
	"regexp"
	"strconv"
	"time"

	"claude-bloodhounds/internal/pytruth"
	"claude-bloodhounds/internal/pyvalue"
	"claude-bloodhounds/internal/store"
)

// kevMaxAge is how old a cached catalog may be before a scan fetches the catalog again.
const kevMaxAge = 20 * time.Hour

// cveID is a CVE id in ASCII digits, with nothing after it.
var cveID = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,}$`)

// datePattern is a date written as yyyy-mm-dd in ASCII digits. Python's pattern took any script's digits in the year,
// and in a day's second digit after a 1 or a 2; CISA writes ASCII.
var datePattern = regexp.MustCompile(`^([0-9]{4})-([0-9]{2})-([0-9]{2})$`)

// Entry is a KEV entry with the fields the analysis uses.
type Entry struct {
	CVEID             string `json:"cveID"`
	DateAdded         string `json:"dateAdded"`
	VendorProject     string `json:"vendorProject"`
	Product           string `json:"product"`
	VulnerabilityName string `json:"vulnerabilityName"`
}

// Catalog is the KEV catalog a scan uses: its entries, and the CVE ids of the entries left out because their text
// hides characters.
type Catalog struct {
	Version string   `json:"catalog_version"`
	Entries []Entry  `json:"entries"`
	LeftOut []string `json:"left_out"`
}

// KEV is how the KEV catalog stands after a scan's refresh, and the catalog in use, which is nil when it is unavailable.
type KEV struct {
	Status
	Catalog *Catalog
}

// kevFile is kev.json.
type kevFile struct {
	Catalog
	FetchedAt string `json:"fetched_at"`
}

// isDate reports whether text is a real date of year 1 or later, written yyyy-mm-dd.
func isDate(text string) bool {
	match := datePattern.FindStringSubmatch(text)
	if match == nil {
		return false
	}
	var fields [3]int
	for i := range fields {
		number, err := strconv.Atoi(match[i+1])
		if err != nil {
			panic("the date field " + match[i+1] + " matched digits but does not parse: " + err.Error())
		}
		fields[i] = number
	}
	year, month, day := fields[0], time.Month(fields[1]), fields[2]
	moment := time.Date(year, month, day, 0, 0, 0, 0, time.UTC)
	return year >= 1 && moment.Year() == year && moment.Month() == month && moment.Day() == day
}

// pythonText is Python's str(value or ""), cut to its first limit characters when limit is above 0. An array or an
// object, whose Python text the scan does not write, is an error.
func pythonText(value any, limit int) (string, error) {
	if !pytruth.Of(value) {
		return "", nil
	}
	text, err := pyvalue.Str(value)
	if err != nil {
		return "", err
	}
	if characters := []rune(text); limit > 0 && len(characters) > limit {
		text = string(characters[:limit])
	}
	return text, nil
}

// parseKEV keeps the fields the analysis uses of each entry of a catalog as CISA sends it. An entry with a malformed id
// or date rejects the whole catalog; one whose vendor, product or name hides characters is left out, and its CVE id
// listed in LeftOut.
func parseKEV(doc any) (Catalog, error) {
	fields, isObject := doc.(map[string]any)
	raw, isList := fields["vulnerabilities"].([]any)
	if !isObject || !isList {
		return Catalog{}, refused("the KEV catalog has no vulnerabilities list")
	}
	if len(raw) == 0 {
		return Catalog{}, refused("the KEV catalog has no entries")
	}
	catalog := Catalog{Entries: []Entry{}, LeftOut: []string{}}
	for index, item := range raw {
		entry, isObject := item.(map[string]any)
		if !isObject {
			return Catalog{}, refused("KEV entry %d is not an object", index)
		}
		cve, isText := entry["cveID"].(string)
		if !isText || !cveID.MatchString(cve) {
			return Catalog{}, refused("KEV entry %d has an invalid cveID", index)
		}
		added, isText := entry["dateAdded"].(string)
		if !isText || !isDate(added) {
			return Catalog{}, refused("KEV entry %d (%s) has an invalid dateAdded", index, cve)
		}
		kept := Entry{CVEID: cve, DateAdded: added}
		for _, field := range []struct {
			name  string
			limit int
			into  *string
		}{{"vendorProject", 200, &kept.VendorProject}, {"product", 200, &kept.Product}, {"vulnerabilityName", 300, &kept.VulnerabilityName}} {
			text, err := pythonText(entry[field.name], field.limit)
			if err != nil {
				return Catalog{}, refused("KEV entry %d (%s) has a %s that %v", index, cve, field.name, err)
			}
			*field.into = text
		}
		if HidesCharacters(kept.VendorProject) || HidesCharacters(kept.Product) || HidesCharacters(kept.VulnerabilityName) {
			catalog.LeftOut = append(catalog.LeftOut, cve)
		} else {
			catalog.Entries = append(catalog.Entries, kept)
		}
	}
	if len(catalog.Entries) == 0 {
		return Catalog{}, refused("every KEV entry holds a control or invisible character")
	}
	version, err := pythonText(fields["catalogVersion"], 0)
	if err != nil {
		return Catalog{}, refused("the KEV catalog has a catalogVersion that %v", err)
	}
	catalog.Version = version
	return catalog, nil
}

// kevCache checks kev.json's catalog as parseKEV checks a fetched one. A cache holding an entry it would leave out, or
// with a left_out list that is not of CVE ids, is malformed.
func kevCache(fields map[string]any) (Catalog, error) {
	catalog, err := parseKEV(map[string]any{"vulnerabilities": fields["entries"], "catalogVersion": fields["catalog_version"]})
	if err != nil {
		return Catalog{}, err
	}
	if len(catalog.LeftOut) > 0 {
		return Catalog{}, refused("it holds an entry with a control or invisible character")
	}
	list, isList := fields["left_out"].([]any)
	if !isList {
		return Catalog{}, refused("it has an invalid left_out list")
	}
	for _, item := range list {
		cve, isText := item.(string)
		if !isText || !cveID.MatchString(cve) {
			return Catalog{}, refused("it has an invalid left_out list")
		}
		catalog.LeftOut = append(catalog.LeftOut, cve)
	}
	return catalog, nil
}

// RefreshKEV uses the cached catalog while it is younger than 20 hours, and fetches it otherwise. A catalog that could
// not be fetched or was rejected leaves the cache in use, stale; with no usable cache the catalog is unavailable.
func RefreshKEV(dataDir string, now time.Time, endpoints Endpoints) (KEV, error) {
	cache, cacheErr, err := readCache(dataDir, "kev.json", kevCache, now)
	if err != nil {
		return KEV{}, err
	}
	if cache != nil && now.Sub(cache.fetched) < kevMaxAge {
		return KEV{Status: fresh(cache.fetchedAt), Catalog: &cache.value}, nil
	}
	catalog, err := fetchKEV(endpoints)
	var failed *feedError
	switch {
	case errors.As(err, &failed) && cache != nil:
		return KEV{Status: stale(cache.fetchedAt, failed.message), Catalog: &cache.value}, nil
	case errors.As(err, &failed):
		return KEV{Status: unavailable(failure(failed.message, cacheErr))}, nil
	case err != nil:
		return KEV{}, err
	}
	written := kevFile{Catalog: catalog, FetchedAt: formatTime(now)}
	if err := store.WriteJSON(store.Join(dataDir, "kev.json"), written); err != nil {
		return KEV{}, err
	}
	return KEV{Status: fresh(written.FetchedAt), Catalog: &catalog}, nil
}

func fetchKEV(endpoints Endpoints) (Catalog, error) {
	doc, err := fetchJSON(endpoints.Client, endpoints.KEV, kevLimit)
	if err != nil {
		return Catalog{}, err
	}
	return parseKEV(doc)
}
