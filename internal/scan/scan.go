// ABOUTME: One scan, under the scan lock: read the last findings and the suppressions, refuse feed caches, collect,
// ABOUTME: refresh the feeds, analyze, then write snapshot.json, report.md and findings.json last, which the mod watches.

//go:build darwin

package scan

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"slices"
	"time"

	"claude-bloodhounds/internal/analyze"
	"claude-bloodhounds/internal/collect"
	"claude-bloodhounds/internal/feeds"
	"claude-bloodhounds/internal/report"
	"claude-bloodhounds/internal/snapshot"
	"claude-bloodhounds/internal/store"
	"claude-bloodhounds/internal/suppress"
)

// Run scans this Mac through sources at now and fetches the feeds at endpoints, writing into the data folder. A file it
// cannot read stops it before it collects, and it writes nothing until the analysis is done, so a scan that stops leaves
// the last scan's files as they were. Another scan holding the lock is a *store.ScanBusyError.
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
		if err := feeds.RefuseCaches(dataDir); err != nil {
			return err
		}
		snap, err := collect.Take(sources, now)
		if err != nil {
			return err
		}
		kev, err := feeds.RefreshKEV(endpoints)
		if err != nil {
			return err
		}
		epss, err := feeds.RefreshEPSS(endpoints, analyze.CVEsIn(snap))
		if err != nil {
			return err
		}
		zeroWire, err := feeds.RefreshZeroWire(endpoints)
		if err != nil {
			return err
		}
		doc = analyze.Analyze(snap, kev, epss, zeroWire, previous, suppressions, now, reportPath)
		if err := writeJSON(store.Join(dataDir, "snapshot.json"), snap); err != nil {
			return err
		}
		if err := store.WriteText(reportPath, report.Render(doc, snap)); err != nil {
			return err
		}
		return writeJSON(findingsPath, doc)
	})
	return doc, err
}

func schemaRefusal(path string) error {
	return &store.DataError{Message: fmt.Sprintf("bloodhounds: %s is not a schema %d file, the only kind this version of "+
		"claude-bloodhounds reads. Delete it and scan again.", path, snapshot.Schema)}
}

// loadPrevious reads the last scan's findings.json, or nil when there is none. A file that is not JSON, is of another
// schema, has no snapshot_taken_at, or holds findings this scan cannot read (a field of the wrong type, an unknown
// severity, an advisory finding with no formula, no status) is a *store.DataError, before the scan collects anything.
func loadPrevious(path string) (*analyze.Previous, error) {
	text, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var whole any
	if err := json.Unmarshal(text, &whole); err != nil {
		return nil, &store.DataError{Message: fmt.Sprintf("bloodhounds: %s is not valid JSON: %v", path, err)}
	}
	fields, isObject := whole.(map[string]any)
	if !isObject || fields["schema"] != float64(snapshot.Schema) {
		return nil, schemaRefusal(path)
	}
	rawFindings, isList := fields["findings"].([]any)
	if !isList {
		return nil, schemaRefusal(path)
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
		// A finding that is null in the file has no fields, so it reads as one with no status.
		entry, _ := rawFindings[i].(map[string]any)
		if _, present := entry["status"]; !present {
			return nil, &store.DataError{Message: fmt.Sprintf("bloodhounds: %s holds the finding %s with no status", path,
				old.Fingerprint)}
		}
	}
	return &previous, nil
}

// writeJSON writes value as indented JSON, whole or not at all, as every state file is written.
func writeJSON(path string, value any) error {
	var text bytes.Buffer
	encoder := json.NewEncoder(&text)
	encoder.SetEscapeHTML(false)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(value); err != nil {
		return fmt.Errorf("cannot write %s as JSON: %w", path, err)
	}
	return store.WriteText(path, text.String())
}
