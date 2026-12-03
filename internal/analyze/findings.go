// ABOUTME: Turns a snapshot into findings: pending updates, settings that are off, sharing that is on, listeners on any
// ABOUTME: network outside Apple's processes, and one coverage finding per collector with errors or feed unavailable.
package analyze

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"claude-bloodhounds/internal/feeds"
	"claude-bloodhounds/internal/snapshot"
	"claude-bloodhounds/internal/suppress"
)

// Severities from worst to least; a finding's place here ranks it.
var Severities = []string{"critical", "high", "medium", "low", "info"}

// Finding is one thing the scan found, as findings.json holds it.
type Finding struct {
	Fingerprint string         `json:"fingerprint"`
	Kind        string         `json:"kind"`
	Source      string         `json:"source"`
	Severity    string         `json:"severity"`
	Title       string         `json:"title"`
	Evidence    string         `json:"evidence"`
	Fix         string         `json:"fix"`
	CVEs        []string       `json:"cves"`
	KEV         bool           `json:"kev"`
	EPSS        *float64       `json:"epss"`
	Advisory    *string        `json:"advisory"`
	Formula     *Formula       `json:"formula"`
	CarriedFrom *string        `json:"carried_from"`
	ZeroWire    []string       `json:"zero_wire"`
	Suppressed  *suppress.Rule `json:"suppressed"`
	Status      string         `json:"status"`
}

// Formula is the Homebrew formula an advisory finding concerns and the upgrade Homebrew offers for it, if any.
type Formula struct {
	Name          string   `json:"name"`
	Version       string   `json:"version"`
	FixedVersions []string `json:"fixed_versions"`
	UpgradeTo     *string  `json:"upgrade_to"`
	Upgrade       *string  `json:"upgrade"`
}

func newFinding(fingerprint, kind, source, severity, title, evidence, fix string) Finding {
	return Finding{Fingerprint: fingerprint, Kind: kind, Source: source, Severity: severity, Title: title,
		Evidence: evidence, Fix: fix, CVEs: []string{}, ZeroWire: []string{}}
}

var postureFindings = []struct{ key, severity, title, fix string }{
	{"filevault", "critical", "FileVault is off",
		"Turn on FileVault in System Settings > Privacy & Security > FileVault."},
	{"sip", "critical", "System Integrity Protection is off",
		"Start up in macOS Recovery, run `csrutil enable` in its Terminal, then restart."},
	{"gatekeeper", "critical", "Gatekeeper is off",
		"Run `sudo spctl --global-enable` yourself in Terminal."},
	{"firewall", "medium", "The application firewall is off",
		"Turn on the firewall in System Settings > Network > Firewall."},
}

// SharingNames are the sharing services in the order the report lists them, with the names it gives them.
var SharingNames = []struct{ Key, Name string }{
	{"remote_login", "Remote Login (ssh)"},
	{"screen_sharing", "Screen Sharing"},
	{"remote_management", "Remote Management"},
	{"file_sharing", "File Sharing (SMB)"},
}

// firewallOpen counts an unknown firewall as off: a check that failed never lowers a severity.
func firewallOpen(snap snapshot.Snapshot) bool {
	return snap.Posture["firewall"] != snapshot.On
}

func firewallWords(snap snapshot.Snapshot) string {
	if snap.Posture["firewall"] == snapshot.Unknown {
		return "the firewall state is unknown"
	}
	return "the firewall is " + snap.Posture["firewall"]
}

func osUpdateFindings(snap snapshot.Snapshot) []Finding {
	var found []Finding
	for _, update := range snap.PendingUpdates {
		severity := "medium"
		if strings.HasPrefix(update.Title, "macOS") {
			severity = "high"
		}
		restart := ""
		if update.Restart {
			restart = ", which needs a restart"
		}
		found = append(found, newFinding("os-update:"+update.Title, "os-update", "pending_updates", severity,
			update.Title+" is available", fmt.Sprintf("softwareupdate lists %s%s.", update.Label, restart),
			"Install it from System Settings > General > Software Update."))
	}
	return found
}

func postureFindingsOf(snap snapshot.Snapshot) []Finding {
	var found []Finding
	for _, check := range postureFindings {
		if snap.Posture[check.key] == snapshot.Off {
			found = append(found, newFinding(fmt.Sprintf("posture:%s:off", check.key), "posture", "posture."+check.key,
				check.severity, check.title, check.key+" reports it off.", check.fix))
		}
	}
	return found
}

func sharingFindings(snap snapshot.Snapshot) []Finding {
	severity := "medium"
	if firewallOpen(snap) {
		severity = "high"
	}
	var found []Finding
	for _, service := range SharingNames {
		if snap.Sharing[service.Key] == snapshot.On {
			found = append(found, newFinding("sharing:"+service.Key, "sharing", "sharing."+service.Key, severity,
				service.Name+" is on", fmt.Sprintf("%s is on and %s.", service.Name, firewallWords(snap)),
				"Turn it off in System Settings > General > Sharing if you do not use it."))
		}
	}
	return found
}

// listenerFindings gives one finding per listener on any network that is not Apple's, while the firewall is not on.
func listenerFindings(snap snapshot.Snapshot) []Finding {
	if !firewallOpen(snap) {
		return nil
	}
	var found []Finding
	for _, listener := range snap.Listeners {
		if listener.Scope != "any" || (listener.Apple != nil && *listener.Apple) {
			continue
		}
		origin := " (its executable could not be read)"
		if listener.Apple != nil {
			origin = ""
		}
		found = append(found, newFinding(fmt.Sprintf("listener:any:%s:%s", listener.Port, listener.Process), "listener",
			"listeners", "medium",
			fmt.Sprintf("%s accepts connections on port %s from any network", listener.Process, listener.Port),
			fmt.Sprintf("%s%s listens on %s:%s and %s.", listener.Process, origin, listener.Address, listener.Port,
				firewallWords(snap)),
			fmt.Sprintf("Quit %s or make it listen on 127.0.0.1 only, or turn on the firewall.", listener.Process)))
	}
	return found
}

// PartialCoverage starts the fingerprint of a check that ran and skipped some items: coverage:partial:<collector>.
const PartialCoverage = "coverage:partial:"

// coverageFindings gives one finding per collector with an error, in the order of the collectors' names, with its
// messages joined, and one when the KEV catalog is unavailable. A collector whose every error is partial filled its
// section and only skipped some items, so it gets coverage:partial; any other error means the check failed, and it gets
// coverage:collector. A collector that met a file in a format this scan does not read yet is told that a newer scan is
// needed, since rerunning this one cannot help.
func coverageFindings(snap snapshot.Snapshot, kev feeds.Status) []Finding {
	messages := map[string][]string{}
	unsupported := map[string]bool{}
	for _, item := range snap.Errors {
		messages[item.Collector] = append(messages[item.Collector], item.Message)
		unsupported[item.Collector] = unsupported[item.Collector] || item.UnsupportedFormat
	}
	failed := snap.FailedCollectors()
	var found []Finding
	for _, collector := range slices.Sorted(maps.Keys(messages)) {
		if !failed[collector] {
			found = append(found, newFinding(PartialCoverage+collector, "coverage", "coverage", "info",
				"Checked "+collector+" but skipped some items", strings.Join(messages[collector], " "),
				"report.md says under Coverage what the scan skipped or read in part as unknown. Check those items "+
					"yourself; the rest of this part of the report is checked."))
			continue
		}
		fix := "Rerun the scan. Until it succeeds, this part of the report is unknown, not clean."
		if unsupported[collector] {
			fix = "The file's format is a version this scan does not read yet, so a newer bloodhounds is needed. Until " +
				"then this part of the report is unknown, not clean."
		}
		found = append(found, newFinding("coverage:collector:"+collector, "coverage", "coverage", "info",
			"Could not check "+collector, strings.Join(messages[collector], " "), fix))
	}
	if why, unavailable := kev.UnavailableBecause(); unavailable {
		found = append(found, newFinding("coverage:kev-unavailable", "coverage", "coverage", "info",
			"The KEV catalog is unavailable", "No usable cached catalog and the fetch failed: "+why,
			"Rerun the scan with network access. Until then no finding can be marked as exploited in the wild."))
	}
	return found
}
