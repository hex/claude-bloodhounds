// ABOUTME: One scan, under the scan lock: read the last findings and the suppressions, collect, refresh the feeds,
// ABOUTME: analyze, then write snapshot.json, report.md and findings.json last, which the mod watches.

//go:build darwin

package scan

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"time"

	"claude-bloodhounds/internal/analyze"
	"claude-bloodhounds/internal/collect"
	"claude-bloodhounds/internal/feeds"
	"claude-bloodhounds/internal/report"
	"claude-bloodhounds/internal/store"
	"claude-bloodhounds/internal/suppress"
)

// Run scans this Mac through sources at now and fetches the feeds at endpoints, writing into the data folder. A file it
// cannot read stops it before it collects. Apart from the feed caches, which a refresh writes as it fetches, it
// writes nothing until the analysis is done, so a scan that stops leaves the last scan's snapshot, report and findings as
// they were. Another scan holding the lock is a *store.ScanBusyError.
func Run(dataDir string, sources collect.Sources, now time.Time, endpoints feeds.Endpoints) (analyze.Doc, error) {
	var doc analyze.Doc
	err := store.ScanLock(dataDir, func() error {
		findingsPath, reportPath := store.Join(dataDir, "findings.json"), store.Join(dataDir, "report.md")
		previous, err := loadPrevious(findingsPath)
		if err != nil {
			return err
		}
		suppressions, err := suppress.Load(dataDir)
		if err != nil {
			return err
		}
		snap, err := collect.Take(sources, now)
		if err != nil {
			return err
		}
		kev, err := feeds.RefreshKEV(dataDir, now, endpoints)
		if err != nil {
			return err
		}
		epss, err := feeds.RefreshEPSS(dataDir, analyze.CVEsIn(snap), now, endpoints)
		if err != nil {
			return err
		}
		zeroWire, err := feeds.RefreshZeroWire(dataDir, now, endpoints)
		if err != nil {
			return err
		}
		osv, err := feeds.LookupOSV(dataDir, analyze.ZeroWireLookups(snap, zeroWire), now, endpoints)
		if err != nil {
			return err
		}
		doc = analyze.Analyze(snap, kev, epss, zeroWire, osv, previous, suppressions, now, reportPath)
		if err := store.WriteJSON(store.Join(dataDir, "snapshot.json"), snap); err != nil {
			return err
		}
		if err := store.WriteText(reportPath, report.Render(doc, snap)); err != nil {
			return err
		}
		return store.WriteJSON(findingsPath, doc)
	})
	return doc, err
}

// loadPrevious reads the last scan's findings.json, or nil when there is none. A file that is not JSON, is of another
// schema, has no snapshot_taken_at, or holds findings this scan cannot read (a field of the wrong type, an unknown
// severity, an advisory or Zero Wire finding with no formula, a Zero Wire finding whose cves is not the one CVE id its fingerprint names, a
// zero-wire: fingerprint on a finding of another kind, no status) is a *store.DataError, before the scan collects
// anything.
func loadPrevious(path string) (*analyze.Previous, error) {
	state, err := store.ReadState(path)
	if state == nil || err != nil {
		return nil, err
	}
	text, fields := state.Text, state.Fields
	rawFindings, isList := fields["findings"].([]any)
	if !isList {
		return nil, &store.SchemaError{Path: path}
	}
	var previous analyze.Previous
	if err := json.Unmarshal(text, &previous); err != nil {
		return nil, &store.DataError{Message: fmt.Sprintf("bloodhounds: %s holds findings this scan cannot read: %v", path, err)}
	}
	if _, present := fields["snapshot_taken_at"]; !present {
		return nil, &store.DataError{Message: fmt.Sprintf("bloodhounds: %s has no snapshot_taken_at", path)}
	}
	for i, old := range previous.Findings {
		if !slices.Contains(analyze.Severities, old.Severity) {
			return nil, &store.DataError{Message: fmt.Sprintf("bloodhounds: %s holds the finding %s of unknown severity %q",
				path, old.Fingerprint, old.Severity)}
		}
		if old.Kind == "brew-vuln" && old.Formula == nil {
			return nil, &store.DataError{Message: fmt.Sprintf("bloodhounds: %s holds the Homebrew advisory finding %s with no formula",
				path, old.Fingerprint)}
		}
		if strings.HasPrefix(old.Fingerprint, "zero-wire:") && old.Kind != "zero-wire" {
			return nil, &store.DataError{Message: fmt.Sprintf("bloodhounds: %s holds the finding %s of kind %q, not zero-wire",
				path, old.Fingerprint, old.Kind)}
		}
		if old.Kind == "zero-wire" && old.Formula == nil {
			return nil, &store.DataError{Message: fmt.Sprintf("bloodhounds: %s holds the Zero Wire finding %s with no formula",
				path, old.Fingerprint)}
		}
		if old.Kind == "zero-wire" && len(old.CVEs) != 1 {
			return nil, &store.DataError{Message: fmt.Sprintf("bloodhounds: %s holds the Zero Wire finding %s with %d ids in cves, "+
				"not one CVE id", path, old.Fingerprint, len(old.CVEs))}
		}
		if old.Kind == "zero-wire" && (!feeds.CVEID.MatchString(old.CVEs[0]) ||
			!strings.HasPrefix(old.Fingerprint, "zero-wire:"+old.CVEs[0]+":")) {
			return nil, &store.DataError{Message: fmt.Sprintf("bloodhounds: %s holds the Zero Wire finding %s with cves %q, "+
				"not the CVE id its fingerprint names", path, old.Fingerprint, old.CVEs)}
		}
		// A finding that is null in the file has no fields, so it reads as one with no status.
		entry, _ := rawFindings[i].(map[string]any)
		if _, present := entry["status"]; !present {
			return nil, &store.DataError{Message: fmt.Sprintf("bloodhounds: %s holds the finding %s with no status", path,
				old.Fingerprint)}
		}
	}
	return &previous, nil
}
