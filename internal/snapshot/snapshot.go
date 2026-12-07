// ABOUTME: The snapshot every collector fills and snapshot.json holds, in the schema 3 shape the Python scan wrote, and
// ABOUTME: how its moments are written and read. A section a collector could not read is nil or "unknown", never empty or clean.
package snapshot

import (
	"cmp"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Schema is the shape of snapshot.json and findings.json. A file of another schema is refused, never misread. It changes
// when a reader of this schema would misread the files; a key old readers ignore, such as snapshot.json's
// claude_plugins, does not change it.
const Schema = 3

// TimeFormat is how the snapshot, the findings and the suppressions write a moment: UTC to the second.
const TimeFormat = "2006-01-02T15:04:05Z"

// pythonTime is the pattern Python 3.9's strptime builds from "%Y-%m-%dT%H:%M:%SZ", case-insensitive as strptime's is.
// Its \d takes ASCII digits only, where Python's also takes other scripts' decimal digits.
var pythonTime = regexp.MustCompile(`(?i)^(\d\d\d\d)-(1[0-2]|0[1-9]|[1-9])-(3[0-1]|[1-2]\d|0[1-9]|[1-9]| [1-9])` +
	`T(2[0-3]|[0-1]\d|\d):([0-5]\d|\d):(6[0-1]|[0-5]\d|\d)Z$`)

// ParseTime reads a moment in UTC as the Python's parse_time did with datetime.strptime: a field may lack its leading
// zero, a day may follow a space, and T and Z may be lower case. Text strptime matches but datetime refuses (year 0,
// the 30th of February, a 60th second) is an error, as it was.
func ParseTime(text string) (time.Time, error) {
	match := pythonTime.FindStringSubmatch(text)
	if match == nil {
		return time.Time{}, fmt.Errorf("%q is not of the form %%Y-%%m-%%dT%%H:%%M:%%SZ", text)
	}
	var fields [6]int
	for i := range fields {
		number, err := strconv.Atoi(strings.TrimPrefix(match[i+1], " "))
		if err != nil {
			panic(fmt.Sprintf("the field %q of %q matched digits but does not parse: %v", match[i+1], text, err))
		}
		fields[i] = number
	}
	year, month, day, hour, minute, second := fields[0], time.Month(fields[1]), fields[2], fields[3], fields[4], fields[5]
	moment := time.Date(year, month, day, hour, minute, second, 0, time.UTC)
	if year < 1 || moment.Month() != month || moment.Day() != day || moment.Second() != second {
		return time.Time{}, fmt.Errorf("%q names no moment: its year, day or second is out of range", text)
	}
	return moment, nil
}

// The states a posture setting or a sharing service reads as.
const (
	On      = "on"
	Off     = "off"
	Unknown = "unknown"
)

// PostureKeys are the posture settings in the order the scan checks them, which is the order of their errors.
var PostureKeys = []string{"filevault", "sip", "gatekeeper", "firewall", "stealth"}

// SharingKeys are the sharing services in the order the scan checks them.
var SharingKeys = []string{"remote_login", "screen_sharing", "file_sharing", "remote_management"}

// Snapshot is what one scan read from this Mac. Posture holds a state for every key of PostureKeys and Sharing one for
// every key of SharingKeys.
type Snapshot struct {
	Schema         int               `json:"schema"`
	TakenAt        string            `json:"taken_at"`
	OS             OS                `json:"os"`
	PendingUpdates []Update          `json:"pending_updates"` // nil when unknown
	Posture        map[string]string `json:"posture"`
	Management     Management        `json:"management"`
	Sharing        map[string]string `json:"sharing"`
	Listeners      []Listener        `json:"listeners"` // nil when unknown
	Apps           []App             `json:"apps"`
	Brew           Brew              `json:"brew"`
	Errors         []CollectorError  `json:"errors"`
	ClaudePlugins  ClaudePlugins     `json:"claude_plugins,omitzero"`
}

// OS is the system's version and build, nil when sw_vers gave none, and the machine's architecture as uname names it.
type OS struct {
	ProductVersion *string `json:"product_version"`
	Build          *string `json:"build"`
	Arch           string  `json:"arch"`
}

// Update is one update softwareupdate offers.
type Update struct {
	Label       string `json:"label"`
	Title       string `json:"title"`
	Version     string `json:"version"`
	Restart     bool   `json:"restart"`
	Recommended bool   `json:"recommended"`
}

// Management is whether the Mac is enrolled in MDM and which system extensions it runs; each is nil when unknown.
type Management struct {
	MDMEnrolled      *bool    `json:"mdm_enrolled"`
	SystemExtensions []string `json:"system_extensions"`
}

// Port is a TCP port number in decimal digits without leading zeros. The Python read lsof's port with int(), which has
// no bound, so a port of any size is kept whole and written to JSON as a bare number.
type Port struct {
	digits string
}

// ParsePort reads ASCII decimal digits as a port, dropping leading zeros. Text of anything else is an error.
func ParsePort(text string) (Port, error) {
	if text == "" || strings.Trim(text, "0123456789") != "" {
		return Port{}, fmt.Errorf("the port %q is not decimal digits", text)
	}
	if digits := strings.TrimLeft(text, "0"); digits != "" {
		return Port{digits}, nil
	}
	return Port{"0"}, nil
}

// String is the port's decimal digits. A Port not made by ParsePort or read from JSON holds none, which is a bug.
func (p Port) String() string {
	if p.digits == "" {
		panic("a Port made without ParsePort")
	}
	return p.digits
}

// Compare orders two ports by their value: the one with fewer digits is smaller, and of equal length the digits decide.
func (p Port) Compare(q Port) int {
	return cmp.Or(cmp.Compare(len(p.String()), len(q.String())), strings.Compare(p.String(), q.String()))
}

func (p Port) MarshalJSON() ([]byte, error) {
	return []byte(p.String()), nil
}

func (p *Port) UnmarshalJSON(data []byte) error {
	port, err := ParsePort(string(data))
	if err != nil {
		return fmt.Errorf("a listener's port is %s, not a whole number", data)
	}
	*p = port
	return nil
}

// Listener is a TCP port a process listens on. Apple is nil when an executable path could not be read.
type Listener struct {
	Port    Port   `json:"port"`
	Address string `json:"address"`
	Scope   string `json:"scope"`
	Process string `json:"process"`
	Apple   *bool  `json:"apple"`
}

// App is an application bundle in an Applications folder.
type App struct {
	BundleID string  `json:"bundle_id"`
	Name     string  `json:"name"`
	Version  *string `json:"version"`
	Path     string  `json:"path"`
}

// Brew is what Homebrew reported. Installed, Outdated and Vulns are nil when unknown or when Homebrew is not present.
// UpdatedAt is when Homebrew last refreshed its list of versions, in TimeFormat, which dates what Outdated compares with;
// it is nil when unknown, when Homebrew is not present, and in a snapshot written before the scan read it.
type Brew struct {
	Present   bool        `json:"present"`
	Installed []Installed `json:"installed"`
	Outdated  []Outdated  `json:"outdated"`
	Vulns     *Vulns      `json:"vulns"`
	UpdatedAt *string     `json:"updated_at"`
}

// Installed is a formula or cask and its version, nil when unknown. SeveralVersions is true when Homebrew lists more
// than one installed version, of which Version is the last; snapshot.json leaves it out when false.
type Installed struct {
	Name            string  `json:"name"`
	Version         *string `json:"version"`
	Cask            bool    `json:"cask"`
	SeveralVersions bool    `json:"several_versions,omitempty"`
}

// Outdated is a formula or cask Homebrew has a newer version of.
type Outdated struct {
	Name      string `json:"name"`
	Installed string `json:"installed"`
	Current   string `json:"current"`
	Cask      bool   `json:"cask"`
	Pinned    bool   `json:"pinned"`
}

// Vulns is what brew vulns found and what it left unchecked: Unscanned maps a formula's short name to brew vulns' reason.
// Checked is the count of formulae it checked, as decimal digits of any size.
type Vulns struct {
	Complete            bool              `json:"complete"`
	Checked             json.Number       `json:"checked"`
	Findings            []VulnFormula     `json:"findings"`
	Skipped             []string          `json:"skipped"`
	Unscanned           map[string]string `json:"unscanned"`
	OutdatedWithoutSBOM []string          `json:"outdated_without_sbom"`
}

// VulnFormula is a formula brew vulns found advisories for.
type VulnFormula struct {
	Formula         string     `json:"formula"`
	Version         string     `json:"version"`
	Vulnerabilities []Advisory `json:"vulnerabilities"`
}

// Advisory is one OSV advisory of a formula.
type Advisory struct {
	ID            string   `json:"id"`
	Severity      string   `json:"severity"`
	Summary       string   `json:"summary"`
	CVEs          []string `json:"cves"`
	FixedVersions []string `json:"fixed_versions"`
	FixCommits    []string `json:"fix_commits"`
	FixPublished  bool     `json:"fix_published"`
}

// CollectorError says why a collector left its section unknown or, when Partial is true, which items it skipped or read
// in part as unknown while it filled its section. UnsupportedFormat is true when a file it reads is in a format version
// this scan does not read yet, which a rerun cannot fix. snapshot.json leaves out either flag when false, so a snapshot
// written without Partial reads every error as a failure.
type CollectorError struct {
	Collector         string `json:"collector"`
	Message           string `json:"message"`
	UnsupportedFormat bool   `json:"unsupported_format,omitempty"`
	Partial           bool   `json:"partial,omitempty"`
}

// FailedCollectors names each collector with an error that is not partial. Its check failed, so the items it skipped
// before it failed say nothing about the rest of its section.
func (s Snapshot) FailedCollectors() map[string]bool {
	failed := map[string]bool{}
	for _, item := range s.Errors {
		if !item.Partial {
			failed[item.Collector] = true
		}
	}
	return failed
}
