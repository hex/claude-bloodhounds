// ABOUTME: The snapshot every collector fills and snapshot.json holds, in the schema 3 shape the Python scan wrote.
// ABOUTME: A section a collector could not read is nil or "unknown", never an empty or clean value.
package snapshot

// Schema is the shape of snapshot.json and findings.json. A file of another schema is refused, never misread.
const Schema = 3

// TimeFormat is how the snapshot, the findings and the suppressions write a moment: UTC to the second.
const TimeFormat = "2006-01-02T15:04:05Z"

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

// Listener is a TCP port a process listens on. Apple is nil when an executable path could not be read.
type Listener struct {
	Port    int    `json:"port"`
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
type Brew struct {
	Present   bool        `json:"present"`
	Installed []Installed `json:"installed"`
	Outdated  []Outdated  `json:"outdated"`
	Vulns     *Vulns      `json:"vulns"`
}

// Installed is a formula or cask and its version, nil when unknown.
type Installed struct {
	Name    string  `json:"name"`
	Version *string `json:"version"`
	Cask    bool    `json:"cask"`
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
type Vulns struct {
	Complete            bool              `json:"complete"`
	Checked             int               `json:"checked"`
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

// CollectorError says why a collector left its section unknown.
type CollectorError struct {
	Collector string `json:"collector"`
	Message   string `json:"message"`
}
