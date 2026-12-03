// ABOUTME: Reads the last scan's findings.json for the brief, refusing a file the brief cannot read: a field of another
// ABOUTME: type than the scan writes, or one the brief reads that is absent or null where it needs a value.
package brief

import (
	"encoding/json"
	"fmt"
	"io"
	"slices"
	"time"

	"claude-bloodhounds/internal/analyze"
	"claude-bloodhounds/internal/snapshot"
	"claude-bloodhounds/internal/store"
)

// Load reads findings.json at path. No file is a *store.DataError that says to scan first; a file of another schema is
// a *store.SchemaError; one the brief cannot read is a *store.DataError naming the file and the field.
func Load(path string) (analyze.Doc, error) {
	state, err := store.ReadState(path)
	if err != nil {
		return analyze.Doc{}, err
	}
	if state == nil {
		return analyze.Doc{}, &store.DataError{Message: "bloodhounds: no scan report yet. Run bloodhounds scan first."}
	}
	var doc analyze.Doc
	if err := json.Unmarshal(state.Text, &doc); err != nil {
		return analyze.Doc{}, &store.DataError{Message: fmt.Sprintf("bloodhounds: %s holds a field the brief cannot read: %v",
			path, err)}
	}
	if err := check(path, state.Fields, doc); err != nil {
		return analyze.Doc{}, err
	}
	return doc, nil
}

// check refuses a findings.json whose fields the brief reads are absent, or null where the scan never writes null; whose
// findings have a severity the brief cannot rank or, for a Homebrew advisory, no formula; whose briefings and findings
// name each other where the other is not there; whose checks have a verdict or a reason no scan writes; or whose
// generated_at is no time.
func check(path string, fields map[string]any, doc analyze.Doc) error {
	var err error
	need := func(steps ...any) {
		if value, present := store.Lookup(fields, steps...); err == nil && (!present || value == nil) {
			err = store.Missing(path, steps...)
		}
	}
	have := func(steps ...any) {
		if _, present := store.Lookup(fields, steps...); err == nil && !present {
			err = store.Missing(path, steps...)
		}
	}
	refuse := func(format string, args ...any) {
		if err == nil {
			err = &store.DataError{Message: fmt.Sprintf("bloodhounds: %s "+format, append([]any{path}, args...)...)}
		}
	}
	need("generated_at")
	need("report_path")
	for _, key := range append(slices.Clone(analyze.Severities), "new", "resolved", "suppressed") {
		need("counts", key)
	}
	need("kev", "status")
	need("epss", "status")
	need("zero_wire", "status")
	need("zero_wire", "briefings")
	need("findings")
	need("new_kev")
	if err != nil {
		return err
	}
	slugs := map[string]bool{}
	for i, b := range doc.ZeroWire.Briefings {
		for _, key := range []string{"slug", "title", "last_reviewed", "findings", "cves", "matched_on"} {
			need("zero_wire", "briefings", i, key)
		}
		for j, check := range b.Checks {
			for _, key := range []string{"formula", "cve", "verdict"} {
				need("zero_wire", "briefings", i, "checks", j, key)
			}
			have("zero_wire", "briefings", i, "checks", j, "record_age_hours")
			if !slices.Contains(analyze.Verdicts, check.Verdict) {
				refuse("holds a check of the Zero Wire briefing %s with the verdict %q, which no scan writes", b.Slug, check.Verdict)
			}
			if check.Verdict == "unverified" && (check.Reason == nil || !analyze.IsReason(*check.Reason)) {
				refuse("holds an unverified check of the Zero Wire briefing %s with no reason a scan writes", b.Slug)
			}
			if check.Verdict != "unverified" && check.Reason != nil {
				refuse("holds a %s check of the Zero Wire briefing %s with a reason, which only an unverified check has",
					check.Verdict, b.Slug)
			}
		}
		slugs[b.Slug] = true
	}
	fingerprints := map[string]bool{}
	for i, item := range doc.Findings {
		for _, key := range []string{"fingerprint", "status", "kind", "severity", "kev", "title", "fix", "cves", "zero_wire"} {
			need("findings", i, key)
		}
		have("findings", i, "epss")
		have("findings", i, "formula")
		if item.Formula != nil {
			need("findings", i, "formula", "name")
			need("findings", i, "formula", "version")
			have("findings", i, "formula", "upgrade_to")
			have("findings", i, "formula", "upgrade")
		}
		if !slices.Contains(analyze.Severities, item.Severity) {
			refuse("holds the finding %s of unknown severity %q", item.Fingerprint, item.Severity)
		}
		if item.Kind == "brew-vuln" && item.Formula == nil {
			refuse("holds the Homebrew advisory finding %s with no formula", item.Fingerprint)
		}
		for _, slug := range item.ZeroWire {
			if !slugs[slug] {
				refuse("holds the finding %s, which names the Zero Wire briefing %s that the file does not hold",
					item.Fingerprint, slug)
			}
		}
		fingerprints[item.Fingerprint] = true
	}
	for _, b := range doc.ZeroWire.Briefings {
		for _, fingerprint := range b.Findings {
			if !fingerprints[fingerprint] {
				refuse("holds the Zero Wire briefing %s, which names the finding %s that the file does not hold", b.Slug,
					fingerprint)
			}
		}
	}
	for i, entry := range doc.NewKEV {
		need("new_kev", i, "possible_match")
		if entry.PossibleMatch {
			for _, key := range []string{"cveID", "vendorProject", "product", "matched_on"} {
				need("new_kev", i, key)
			}
		}
	}
	if err != nil {
		return err
	}
	if _, timeErr := snapshot.ParseTime(doc.GeneratedAt); timeErr != nil {
		return &store.DataError{Message: fmt.Sprintf("bloodhounds: %s has a generated_at that is no time: %v", path, timeErr)}
	}
	return nil
}

// Print writes the brief of the scan findings.json in the data folder holds, at now: the JSON the pane reads, one line,
// or the Markdown for the chat.
func Print(dataDir string, asJSON bool, now time.Time, home string, out io.Writer) error {
	doc, err := Load(store.Join(dataDir, "findings.json"))
	if err != nil {
		return err
	}
	view := Of(doc, now, home)
	if !asJSON {
		_, err := io.WriteString(out, Markdown(view))
		return err
	}
	encoder := json.NewEncoder(out)
	encoder.SetEscapeHTML(false)
	return encoder.Encode(view)
}
