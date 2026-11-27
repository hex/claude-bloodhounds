// ABOUTME: FIRST's EPSS scores for the CVE ids of a scan's findings, fetched 100 ids a request on every scan that has
// ABOUTME: any, and cached in epss.json for a scan whose fetch fails. A score is a number from 0 to 1 or rejects the answer.
package feeds

import (
	"encoding/json"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strings"
	"time"

	"claude-bloodhounds/internal/pyvalue"
	"claude-bloodhounds/internal/store"
)

// epssBatch is how many CVE ids one EPSS request asks for.
const epssBatch = 100

// decimalText is the text Python's float() reads as a number written in decimal, once stripped: a sign, ASCII digits
// with single underscores between them, a point and an exponent. float() also reads inf, infinity and nan, which no
// score can be, and other scripts' digits, which FIRST does not write.
var decimalText = regexp.MustCompile(`^[+-]?(?:[0-9](?:_?[0-9])*(?:\.(?:[0-9](?:_?[0-9])*)?)?|\.[0-9](?:_?[0-9])*)(?:[eE][+-]?[0-9](?:_?[0-9])*)?$`)

// EPSS is how the EPSS scores stand after a scan's refresh, and the scores in use by CVE id, empty when there are none.
type EPSS struct {
	Status
	Scores map[string]float64
}

// epssFile is epss.json.
type epssFile struct {
	FetchedAt string             `json:"fetched_at"`
	Scores    map[string]float64 `json:"scores"`
}

// epssScore reads a score as Python's float() reads it: the API sends a decimal string, and a JSON number is accepted
// too, a boolean never. Anything that is not a number from 0 to 1 is an error.
func epssScore(value any) (float64, error) {
	bad := refused("an EPSS row has an epss that is not a number from 0 to 1")
	var score float64
	switch v := value.(type) {
	case json.Number:
		score = pyvalue.FloatOf(v)
		// A JSON integer is Python's int, whose zero has no sign.
		if pyvalue.IsInteger(v) && score == 0 {
			score = 0
		}
	case string:
		text := pyvalue.Strip(v)
		if !decimalText.MatchString(text) {
			return 0, bad
		}
		score = pyvalue.FloatOf(json.Number(strings.ReplaceAll(text, "_", "")))
	default:
		return 0, bad
	}
	if !(score >= 0 && score <= 1) {
		return 0, bad
	}
	return score, nil
}

// parseEPSS reads the scores of an EPSS answer by CVE id. One malformed row rejects the answer.
func parseEPSS(doc any) (map[string]float64, error) {
	fields, isObject := doc.(map[string]any)
	data, isList := fields["data"].([]any)
	if !isObject || !isList {
		return nil, refused("the EPSS answer has no data list")
	}
	scores := map[string]float64{}
	for _, item := range data {
		row, isObject := item.(map[string]any)
		cve, hasCVE := row["cve"]
		value, hasScore := row["epss"]
		if !isObject || !hasCVE || !hasScore {
			return nil, refused("an EPSS row lacks a cve or an epss")
		}
		id, isText := cve.(string)
		if !isText || !CVEID.MatchString(id) {
			return nil, refused("an EPSS row has an invalid cve")
		}
		score, err := epssScore(value)
		if err != nil {
			return nil, err
		}
		scores[id] = score
	}
	return scores, nil
}

// epssCache checks epss.json's scores as parseEPSS checks an answer's rows, in the order of their CVE ids.
func epssCache(fields map[string]any) (map[string]float64, error) {
	scores, isObject := fields["scores"].(map[string]any)
	if !isObject {
		return nil, refused("it has no scores object")
	}
	rows := []any{}
	for _, cve := range slices.Sorted(maps.Keys(scores)) {
		rows = append(rows, map[string]any{"cve": cve, "epss": scores[cve]})
	}
	return parseEPSS(map[string]any{"data": rows})
}

// RefreshEPSS fetches the scores of the CVE ids, 100 a request in sorted order. When any request fails or its answer is
// rejected, the cached scores of these ids stand in, stale; with no usable cache every score is unknown. With no CVE ids
// none are needed.
func RefreshEPSS(dataDir string, cves []string, now time.Time, endpoints Endpoints) (EPSS, error) {
	if len(cves) == 0 {
		return EPSS{Status: Status{state: NotNeeded}, Scores: map[string]float64{}}, nil
	}
	scores, err := fetchEPSS(endpoints, slices.Compact(slices.Sorted(slices.Values(cves))))
	var failed *feedError
	if errors.As(err, &failed) {
		cache, cacheErr, err := readCache(dataDir, "epss.json", epssCache, now)
		if err != nil {
			return EPSS{}, err
		}
		if cache == nil {
			return EPSS{Status: unavailable(failure(failed.message, cacheErr)), Scores: map[string]float64{}}, nil
		}
		kept := map[string]float64{}
		for _, cve := range cves {
			if score, known := cache.value[cve]; known {
				kept[cve] = score
			}
		}
		return EPSS{Status: stale(cache.fetchedAt, failed.message), Scores: kept}, nil
	}
	if err != nil {
		return EPSS{}, err
	}
	written := epssFile{FetchedAt: formatTime(now), Scores: scores}
	if err := store.WriteJSON(store.Join(dataDir, "epss.json"), written); err != nil {
		return EPSS{}, err
	}
	return EPSS{Status: fresh(written.FetchedAt), Scores: scores}, nil
}

// fetchEPSS fetches the scores of the sorted CVE ids, one request per batch, and fails when any request does.
func fetchEPSS(endpoints Endpoints, wanted []string) (map[string]float64, error) {
	scores := map[string]float64{}
	for batch := range slices.Chunk(wanted, epssBatch) {
		doc, err := fetchJSON(endpoints.Client, endpoints.EPSS+"?cve="+strings.Join(batch, ","), epssLimit)
		if err != nil {
			return nil, err
		}
		answer, err := parseEPSS(doc)
		if err != nil {
			return nil, err
		}
		maps.Copy(scores, answer)
	}
	return scores, nil
}
