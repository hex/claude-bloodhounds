// ABOUTME: The brief's shape, what brief --json prints for the pane above the prompt, and the links it may carry: a URL
// ABOUTME: is built only from an id that passes its check. view.go builds it, markdown.go writes it for the chat.
package brief

import (
	"encoding/json"
	"fmt"
	"regexp"

	"claude-bloodhounds/internal/analyze"
	"claude-bloodhounds/internal/feeds"
)

// Version is the shape of brief --json that the pane reads.
const Version = 2

const (
	appleReleases = "https://support.apple.com/en-us/100100"
	// noNewer starts the fix analyze gives an advisory of a formula Homebrew has no newer version of.
	noNewer = "Homebrew has no newer version"
)

// formulaName is a core formula's name, which has a page on formulae.brew.sh; a tap formula (user/tap/name) does not.
var formulaName = regexp.MustCompile(`^[a-z0-9][a-z0-9@._+-]*$`)

var sources = []Link{
	{"CISA KEV catalog", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"},
	{"FIRST EPSS", "https://www.first.org/epss/"},
	{"OSV", "https://osv.dev"},
	{"Apple security releases", appleReleases},
	{"Cloudflare Radar Zero Wire", "https://radar.cloudflare.com/zero-wire"},
}

// Brief is what brief --json prints, the pane's input.
type Brief struct {
	Version     int            `json:"version"`
	GeneratedAt string         `json:"generated_at"`
	AgeHours    int64          `json:"age_hours"`
	Stale       bool           `json:"stale"`
	Counts      analyze.Counts `json:"counts"`
	KEV         string         `json:"kev"`
	EPSS        string         `json:"epss"`
	ZeroWire    ZeroWire       `json:"zero_wire"`
	Actions     []Action       `json:"actions"`
	Homebrew    []HomebrewRow  `json:"homebrew"`
	Shared      []Shared       `json:"shared"`
	Outdated    *string        `json:"outdated"`
	NewKEV      NewKEV         `json:"new_kev"`
	Unknown     []Coverage     `json:"unknown"`
	Partial     []Coverage     `json:"partial"`
	Report      string         `json:"report"`
	Sources     []Link         `json:"sources"`
}

// Link is a label and the page it opens.
type Link struct {
	Label string `json:"label"`
	URL   string `json:"url"`
}

// Action is an open finding the person can fix on this Mac.
type Action struct {
	Fingerprint string `json:"fingerprint"`
	Severity    string `json:"severity"`
	Title       string `json:"title"`
	Fix         string `json:"fix"`
	IsNew       bool   `json:"is_new"`
	Network     bool   `json:"network"`
	Link        *Link  `json:"link"`
}

// HomebrewRow is one formula with open advisories.
type HomebrewRow struct {
	Formula    string         `json:"formula"`
	Version    string         `json:"version"`
	URL        *string        `json:"url"`
	Severities SeverityCounts `json:"severities"`
	Worst      string         `json:"worst"`
	Advisories int            `json:"advisories"`
	CVEs       int            `json:"cves"`
	KEV        bool           `json:"kev"`
	TopEPSS    *TopEPSS       `json:"top_epss"`
	UpgradeTo  *string        `json:"upgrade_to"`
	Upgrade    *string        `json:"upgrade"`
	Fix        *string        `json:"fix"`
	Briefings  []Link         `json:"briefings"`
}

// SeverityCount is how many of a formula's advisories have one severity.
type SeverityCount struct {
	Severity string
	Count    int
}

// SeverityCounts are a formula's advisories by severity, worst first, leaving out severities it has none of. JSON writes
// them as one object in that order.
type SeverityCounts []SeverityCount

func (counts SeverityCounts) MarshalJSON() ([]byte, error) {
	text := []byte("{")
	for i, count := range counts {
		if i > 0 {
			text = append(text, ',')
		}
		key, err := json.Marshal(count.Severity)
		if err != nil {
			return nil, err
		}
		text = append(append(text, key...), ':')
		text = append(text, []byte(fmt.Sprint(count.Count))...)
	}
	return append(text, '}'), nil
}

// TopEPSS is the highest EPSS score of any one CVE among a formula's advisories, with the first CVE id of the advisory
// that has it, or none when no id there is a CVE id.
type TopEPSS struct {
	Score float64 `json:"score"`
	CVE   *string `json:"cve"`
	URL   *string `json:"url"`
}

// CVELink is a CVE id and NVD's page for it, or no page when the id is not a CVE id.
type CVELink struct {
	CVE string  `json:"cve"`
	URL *string `json:"url"`
}

// Shared are CVE ids that more than one formula carries, by the formulae that share them.
type Shared struct {
	Formulae []string  `json:"formulae"`
	CVEs     []CVELink `json:"cves"`
}

// ZeroWire is how the Zero Wire feed stood and the briefings that concern this Mac.
type ZeroWire struct {
	Status    string        `json:"status"`
	Briefings []BriefingRow `json:"briefings"`
}

// BriefingRow is a Zero Wire briefing with the CVE ids it shares with findings here and the formulae they are in, the
// check of each formula its tags name against each of its CVE ids, and the apps and formulae its tags name that no
// check covers (PossibleMatch).
type BriefingRow struct {
	Slug          string     `json:"slug"`
	Title         string     `json:"title"`
	URL           string     `json:"url"`
	LastReviewed  string     `json:"last_reviewed"`
	FoundCVEs     []CVELink  `json:"found_cves"`
	Formulae      []string   `json:"formulae"`
	MatchedOn     []string   `json:"matched_on"`
	Checks        []CheckRow `json:"checks"`
	PossibleMatch []string   `json:"possible_match"`
}

// CheckRow is a formula checked against one CVE id of a briefing: its installed version, the verdict (fixed, affected or
// unverified), the fixed version that decided it, the reason it is unverified with that reason's words, and the age in
// hours at the scan of an old cached record that gave the verdict.
type CheckRow struct {
	Formula        string   `json:"formula"`
	Installed      *string  `json:"installed"`
	CVE            CVELink  `json:"cve"`
	Verdict        string   `json:"verdict"`
	FixedIn        *string  `json:"fixed_in"`
	Reason         *string  `json:"reason"`
	ReasonLabel    *string  `json:"reason_label"`
	RecordAgeHours *float64 `json:"record_age_hours"`
}

// NewKEV is how many KEV entries are new since the last scan, and those that may concern this Mac.
type NewKEV struct {
	Count   int        `json:"count"`
	Matches []KEVMatch `json:"matches"`
}

// KEVMatch is a new KEV entry that may concern this Mac.
type KEVMatch struct {
	CVE       string   `json:"cve"`
	URL       *string  `json:"url"`
	Vendor    string   `json:"vendor"`
	Product   string   `json:"product"`
	MatchedOn []string `json:"matched_on"`
}

// Coverage is a coverage finding's title and fix: in Unknown, something the scan could not check; in Partial, a check
// that ran and skipped some items.
type Coverage struct {
	Title string `json:"title"`
	Fix   string `json:"fix"`
}

// CVEURL is NVD's page for a CVE id, or nil for any other text: a URL is never built from text that fails the check.
func CVEURL(cve string) *string {
	if !feeds.CVEID.MatchString(cve) {
		return nil
	}
	url := "https://nvd.nist.gov/vuln/detail/" + cve
	return &url
}

func kevURL(cve string) *string {
	if !feeds.CVEID.MatchString(cve) {
		return nil
	}
	url := "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + cve
	return &url
}

// FormulaURL is Homebrew's page for a core formula, or nil for a tap formula or any name outside core's form.
func FormulaURL(name string) *string {
	if !formulaName.MatchString(name) {
		return nil
	}
	url := "https://formulae.brew.sh/formula/" + name
	return &url
}
