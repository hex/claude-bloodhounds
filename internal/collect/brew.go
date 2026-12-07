// ABOUTME: Reads Homebrew: the installed formulae and casks, what brew outdated lists, the advisories brew vulns finds, and
// ABOUTME: when it last refreshed its list of versions.
// ABOUTME: A name or version outside its characters is skipped or read as unknown with an error, never quoted as found.
package collect

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"claude-bloodhounds/internal/feeds"
	"claude-bloodhounds/internal/pytruth"
	"claude-bloodhounds/internal/pyvalue"
	"claude-bloodhounds/internal/run"
	"claude-bloodhounds/internal/snapshot"
)

var (
	formulaName    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._+/-]{0,127}$`)
	packageVersion = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+~:,-]{0,63}$`)
	vulnID         = regexp.MustCompile(`^[A-Z][A-Z0-9]*-[A-Za-z0-9._:-]{1,64}$`)
	fixCommit      = regexp.MustCompile(`^[0-9a-f]{40}$`)
	fixedVersion   = regexp.MustCompile(`^v?[0-9][0-9A-Za-z]*(?:[._+~-][0-9A-Za-z]+){0,15}$`)
)

const (
	nameSkipped  = "skipped a package name with characters outside A-Z a-z 0-9 @ . _ + / -"
	versionChars = "A-Z a-z 0-9 . _ + ~ : , -"
	// summaryLimit and reasonLimit are how many characters of an advisory's summary and of brew vulns' reason for not
	// scanning a formula the snapshot keeps.
	summaryLimit = 2000
	reasonLimit  = 200
)

// advisorySeverities are the ratings brew vulns gives; any other reads as UNKNOWN.
var advisorySeverities = []string{"CRITICAL", "HIGH", "MEDIUM", "MODERATE", "LOW", "UNKNOWN"}

// collectBrew reads Homebrew when the sources name it; without it, Homebrew is not present and every part is nil.
func collectBrew(sources Sources, errs *errorList) (snapshot.Brew, error) {
	if sources.Brew == nil {
		return snapshot.Brew{}, nil
	}
	brew := snapshot.Brew{Present: true}
	var err error
	if brew.Installed, err = brewInstalled(*sources.Brew, errs); err != nil {
		return brew, err
	}
	if brew.Outdated, err = brewOutdated(*sources.Brew, errs); err != nil {
		return brew, err
	}
	if brew.Vulns, err = brewVulns(*sources.Brew, errs); err != nil {
		return brew, err
	}
	brew.UpdatedAt, err = brewUpdatedAt(*sources.Brew, errs)
	return brew, err
}

// packagesFile matches the file Homebrew downloads its list of formulae and casks into, named for the macOS version and
// processor, and not the ETag or unpacked payload it keeps beside it.
const packagesFile = "packages.*.jws.json"

// brewUpdatedAt is when Homebrew last refreshed the list of versions brew outdated compares with: the newest
// modification time among the regular files matching packagesFile in api/internal of the folder brew --cache names.
// Homebrew sets that time only after a download or revalidation of the list that succeeded. The scan runs brew with its
// automatic update off, which leaves the list as it is unless HOMEBREW_FORCE_API_AUTO_UPDATE is set. It is nil without an
// error when there is no such file, as for a Homebrew that has only ever read its formulae from taps, and nil with one
// when brew --cache fails or names no absolute path, or the folder cannot be read.
func brewUpdatedAt(tool run.Tool, errs *errorList) (*string, error) {
	const collector = "brew.updated_at"
	answer, ok, err := outputOf(tool, "brew", collector, errs, "--cache")
	if err != nil || !ok {
		return nil, err
	}
	cache := strings.TrimSuffix(answer.Stdout, "\n")
	if !filepath.IsAbs(cache) || strings.ContainsAny(cache, "\n\x00") {
		errs.add(collector, "brew --cache printed no absolute path")
		return nil, nil
	}
	unreadable := func(err error) (*string, error) {
		var failed *fs.PathError
		if !errors.As(err, &failed) {
			return nil, err
		}
		errs.add(collector, "cannot read when Homebrew last refreshed its list of versions: api/internal in its cache: "+
			failed.Err.Error())
		return nil, nil
	}
	entries, err := os.ReadDir(filepath.Join(cache, "api", "internal"))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return unreadable(err)
	}
	var newest *time.Time
	for _, entry := range entries {
		if matches, _ := filepath.Match(packagesFile, entry.Name()); !matches || !entry.Type().IsRegular() {
			continue
		}
		info, err := entry.Info()
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return unreadable(err)
		}
		if modified := info.ModTime(); newest == nil || modified.After(*newest) {
			newest = &modified
		}
	}
	if newest == nil {
		return nil, nil
	}
	updated := newest.UTC().Format(snapshot.TimeFormat)
	return &updated, nil
}

// validFormula returns name as text when it is text of a formula name's characters; ok is false, with the skipped name
// recorded, when it is not.
func validFormula(name any, collector string, errs *errorList) (text string, ok bool) {
	if text, isText := name.(string); isText && formulaName.MatchString(text) {
		return text, true
	}
	errs.addPartial(collector, nameSkipped)
	return "", false
}

// brewInstalled lists the formulae, then the casks, with their versions, the last one when brew lists several; nil when
// the formulae cannot be listed. brew lists no cask at all when one has left its tap, and then the formulae stay.
func brewInstalled(tool run.Tool, errs *errorList) ([]snapshot.Installed, error) {
	const collector = "brew.installed"
	installed := []snapshot.Installed{}
	for _, kind := range []string{"formula", "cask"} {
		answer, ok, err := outputOf(tool, "brew", collector, errs, "list", "--"+kind, "--versions")
		if err != nil {
			return nil, err
		}
		if !ok {
			if kind == "formula" {
				return nil, nil
			}
			continue
		}
		for _, line := range splitLines(answer.Stdout) {
			parts := strings.FieldsFunc(line, pyvalue.IsSpace)
			if len(parts) == 0 {
				continue
			}
			if _, ok := validFormula(parts[0], collector, errs); !ok {
				continue
			}
			var version *string
			if last := parts[len(parts)-1]; len(parts) > 1 {
				if packageVersion.MatchString(last) {
					version = &last
				} else {
					errs.addPartial(collector, fmt.Sprintf("read the version of %s as unknown: it holds characters outside %s", parts[0],
						versionChars))
				}
			}
			installed = append(installed, snapshot.Installed{Name: parts[0], Version: version, Cask: kind == "cask",
				SeveralVersions: len(parts) > 2})
		}
	}
	return installed, nil
}

// brewOutdated lists the formulae and casks Homebrew has a newer version of, casks included whatever their auto-update
// setting; nil when brew outdated fails or prints JSON of another shape.
func brewOutdated(tool run.Tool, errs *errorList) ([]snapshot.Outdated, error) {
	answer, ok, err := outputOf(tool, "brew", "brew.outdated", errs, "outdated", "--json=v2", "--greedy")
	if err != nil || !ok {
		return nil, err
	}
	outdated, err := parseOutdated(answer.Stdout, errs)
	if err != nil {
		errs.add("brew.outdated", "brew outdated printed unexpected JSON: "+err.Error())
		return nil, nil
	}
	return outdated, nil
}

func parseOutdated(text string, errs *errorList) ([]snapshot.Outdated, error) {
	doc, err := jsonObject(text)
	if err != nil {
		return nil, err
	}
	outdated := []snapshot.Outdated{}
	for _, kind := range []string{"formulae", "casks"} {
		items, err := arrayField(doc, kind, "the top level")
		if err != nil {
			return nil, err
		}
		for i, raw := range items {
			where := fmt.Sprintf("%s[%d]", kind, i)
			item, err := asObject(raw, where)
			if err != nil {
				return nil, err
			}
			nameValue, err := field(item, "name", where)
			if err != nil {
				return nil, err
			}
			name, ok := validFormula(nameValue, "brew.outdated", errs)
			if !ok {
				continue
			}
			pinnedValue, err := field(item, "pinned", where)
			if err != nil {
				return nil, err
			}
			pinned, isBool := pinnedValue.(bool)
			if !isBool {
				return nil, fmt.Errorf("pinned of %s is %s, not true or false", name, jsonText(pinnedValue))
			}
			installedVersions, err := arrayField(item, "installed_versions", where)
			if err != nil {
				return nil, err
			}
			current, err := field(item, "current_version", where)
			if err != nil {
				return nil, err
			}
			var versions []string
			for _, version := range append(slices.Clone(installedVersions), current) {
				if text, isText := version.(string); isText && packageVersion.MatchString(text) {
					versions = append(versions, text)
				}
			}
			if len(versions) != len(installedVersions)+1 {
				errs.addPartial("brew.outdated", fmt.Sprintf("skipped %s: a version holds characters outside %s", name, versionChars))
				continue
			}
			outdated = append(outdated, snapshot.Outdated{Name: name, Installed: strings.Join(versions[:len(versions)-1], ", "),
				Current: versions[len(versions)-1], Cask: kind == "casks", Pinned: pinned})
		}
	}
	return outdated, nil
}

// brewVulns reads the advisories brew vulns found. It exits 1 when it finds any, so its JSON on stdout is the answer
// whatever the exit code; nil when it printed none or JSON of another shape.
func brewVulns(tool run.Tool, errs *errorList) (*snapshot.Vulns, error) {
	const collector = "brew.vulns"
	result, ok, err := command(tool, collector, errs, "vulns", "--json")
	if err != nil || !ok {
		return nil, err
	}
	doc, err := jsonObject(result.Stdout)
	if err != nil {
		errs.add(collector, fmt.Sprintf("brew vulns exited %d without JSON on stdout: %s", result.Code,
			tail(errOrOut(result.Stderr, result.Stdout), tailLimit)))
		return nil, nil
	}
	vulns, err := parseVulns(doc, errs)
	if err != nil {
		errs.add(collector, "brew vulns printed unexpected JSON: "+err.Error())
		return nil, nil
	}
	return vulns, nil
}

// parseVulns reads brew vulns' report, recording each name, id, version, summary, severity and fixed version it skips
// or reads as unknown in the order collect.py records them.
func parseVulns(doc map[string]any, errs *errorList) (*snapshot.Vulns, error) {
	const collector = "brew.vulns"
	items, err := arrayField(doc, "findings", "the top level")
	if err != nil {
		return nil, err
	}
	findings := []snapshot.VulnFormula{}
	for i, raw := range items {
		where := fmt.Sprintf("findings[%d]", i)
		item, err := asObject(raw, where)
		if err != nil {
			return nil, err
		}
		nameValue, err := field(item, "formula", where)
		if err != nil {
			return nil, err
		}
		name, ok := validFormula(nameValue, collector, errs)
		if !ok {
			continue
		}
		rawAdvisories, err := arrayField(item, "vulnerabilities", where)
		if err != nil {
			return nil, err
		}
		advisories := []snapshot.Advisory{}
		for j, raw := range rawAdvisories {
			advisory, ok, err := parseAdvisory(raw, fmt.Sprintf("%s.vulnerabilities[%d]", where, j), errs)
			if err != nil {
				return nil, err
			}
			if ok {
				advisories = append(advisories, advisory)
			}
		}
		versionValue, err := field(item, "version", where)
		if err != nil {
			return nil, err
		}
		version, isText := versionValue.(string)
		if !isText || !packageVersion.MatchString(version) {
			errs.addPartial(collector, fmt.Sprintf("read the version of %s as unknown: it holds characters outside %s", name, versionChars))
			version = "unknown"
		}
		findings = append(findings, snapshot.VulnFormula{Formula: name, Version: version, Vulnerabilities: advisories})
	}
	unscannedValue, err := field(doc, "unscanned_formulae", "the top level")
	if err != nil {
		return nil, err
	}
	staleValue, err := field(doc, "outdated_without_sbom", "the top level")
	if err != nil {
		return nil, err
	}
	skippedValue, err := field(doc, "skipped_formulae", "the top level")
	if err != nil {
		return nil, err
	}
	unscanned, isObject := unscannedValue.(map[string]any)
	skipped, skippedIsList := skippedValue.([]any)
	stale, staleIsList := staleValue.([]any)
	if !isObject || !skippedIsList || !staleIsList {
		return nil, fmt.Errorf("skipped_formulae and outdated_without_sbom must be lists and unscanned_formulae an object")
	}
	reasons := map[string]string{}
	for _, name := range slices.Sorted(maps.Keys(unscanned)) {
		if _, ok := validFormula(name, collector, errs); !ok {
			continue
		}
		reason, err := pyvalue.Str(unscanned[name])
		if err != nil {
			return nil, fmt.Errorf("the reason unscanned_formulae gives for %s %v", name, err)
		}
		reasons[name] = firstCharacters(reason, reasonLimit)
		if feeds.HidesCharacters(reasons[name]) {
			errs.addPartial(collector, fmt.Sprintf("read the reason brew vulns gave for %s as unknown: it holds a control or invisible "+
				"character", name))
			reasons[name] = "unknown"
		}
	}
	completeValue, err := field(doc, "complete", "the top level")
	if err != nil {
		return nil, err
	}
	checkedValue, err := field(doc, "checked", "the top level")
	if err != nil {
		return nil, err
	}
	checked, err := pythonInt(checkedValue)
	if err != nil {
		return nil, fmt.Errorf("checked %v", err)
	}
	return &snapshot.Vulns{
		Complete:            pytruth.Of(completeValue),
		Checked:             json.Number(checked),
		Findings:            findings,
		Skipped:             validNames(skipped, collector, errs),
		Unscanned:           reasons,
		OutdatedWithoutSBOM: validNames(stale, collector, errs),
	}, nil
}

// parseAdvisory reads one advisory; ok is false when its id is not an advisory id, so it is skipped.
func parseAdvisory(raw any, where string, errs *errorList) (advisory snapshot.Advisory, ok bool, err error) {
	const collector = "brew.vulns"
	fields, err := asObject(raw, where)
	if err != nil {
		return advisory, false, err
	}
	idValue, err := field(fields, "id", where)
	if err != nil {
		return advisory, false, err
	}
	id, isText := idValue.(string)
	if !isText || !vulnID.MatchString(id) {
		errs.addPartial(collector, "skipped an advisory id that is not PREFIX-id in A-Z a-z 0-9 . _ : -")
		return advisory, false, nil
	}
	aliases, err := listOrNone(fields["aliases"], "aliases of "+id)
	if err != nil {
		return advisory, false, err
	}
	summary := ""
	if value := fields["summary"]; pytruth.Of(value) {
		if summary, err = pyvalue.Str(value); err != nil {
			return advisory, false, fmt.Errorf("the summary of %s %v", id, err)
		}
	}
	summary = firstCharacters(pyvalue.Strip(summary), summaryLimit)
	if feeds.HidesCharacters(summary) {
		errs.addPartial(collector, fmt.Sprintf("dropped the summary of %s: it holds a control or invisible character", id))
		summary = ""
	}
	listed, err := listOrNone(fields["fixed_versions"], "fixed_versions of "+id)
	if err != nil {
		return advisory, false, err
	}
	advisory = snapshot.Advisory{ID: id, Summary: summary, FixedVersions: []string{}, FixCommits: []string{},
		FixPublished: len(listed) > 0, CVEs: []string{}}
	for _, value := range listed {
		text, isText := value.(string)
		switch {
		case !isText:
		case fixCommit.MatchString(text):
			advisory.FixCommits = append(advisory.FixCommits, text)
		case fixedVersion.MatchString(text):
			advisory.FixedVersions = append(advisory.FixedVersions, text)
		}
	}
	if dropped := len(listed) - len(advisory.FixedVersions) - len(advisory.FixCommits); dropped > 0 {
		versions, verb := "fixed versions", "are"
		if dropped == 1 {
			versions, verb = "fixed version", "is"
		}
		errs.addPartial(collector, fmt.Sprintf("dropped %d %s of %s that %s neither a version nor a 40-hex commit", dropped, versions, id, verb))
	}
	advisory.Severity = "UNKNOWN"
	if value := fields["severity"]; pytruth.Of(value) {
		text, isText := value.(string)
		if upper := strings.ToUpper(text); isText && slices.Contains(advisorySeverities, upper) {
			advisory.Severity = upper
		} else {
			errs.addPartial(collector, fmt.Sprintf("read the severity of %s as UNKNOWN: it is not CRITICAL, HIGH, MEDIUM, MODERATE or LOW", id))
		}
	}
	for _, name := range append([]any{id}, aliases...) {
		if text, isText := name.(string); isText && feeds.CVEID.MatchString(text) && !slices.Contains(advisory.CVEs, text) {
			advisory.CVEs = append(advisory.CVEs, text)
		}
	}
	slices.Sort(advisory.CVEs)
	return advisory, true, nil
}

// validNames are the formula names of a list that are text of a formula name's characters, sorted; each other one is
// recorded as skipped.
func validNames(names []any, collector string, errs *errorList) []string {
	valid := []string{}
	for _, name := range names {
		if text, ok := validFormula(name, collector, errs); ok {
			valid = append(valid, text)
		}
	}
	slices.Sort(valid)
	return valid
}

// firstCharacters is text cut to its first limit characters, as Python's text[:limit] cuts it.
func firstCharacters(text string, limit int) string {
	if utf8.RuneCountInString(text) <= limit {
		return text
	}
	return string([]rune(text)[:limit])
}

// jsonObject decodes text that must hold one JSON object.
func jsonObject(text string) (map[string]any, error) {
	doc, err := decodeJSON(text)
	if err != nil {
		return nil, err
	}
	object, isObject := doc.(map[string]any)
	if !isObject {
		return nil, fmt.Errorf("top level is %s, not an object", jsonKind(doc))
	}
	return object, nil
}

func asObject(value any, where string) (map[string]any, error) {
	object, isObject := value.(map[string]any)
	if !isObject {
		return nil, fmt.Errorf("%s is %s, not an object", where, jsonKind(value))
	}
	return object, nil
}

func field(object map[string]any, name, where string) (any, error) {
	value, present := object[name]
	if !present {
		return nil, fmt.Errorf("%s has no %s", where, name)
	}
	return value, nil
}

func arrayField(object map[string]any, name, where string) ([]any, error) {
	value, err := field(object, name, where)
	if err != nil {
		return nil, err
	}
	items, isArray := value.([]any)
	if !isArray {
		return nil, fmt.Errorf("%s of %s is %s, not an array", name, where, jsonKind(value))
	}
	return items, nil
}

// listOrNone reads a value collect.py reads as "value or []": a false value is no items, and any other value must be an
// array.
func listOrNone(value any, what string) ([]any, error) {
	if !pytruth.Of(value) {
		return nil, nil
	}
	items, isArray := value.([]any)
	if !isArray {
		return nil, fmt.Errorf("%s is %s, not an array", what, jsonKind(value))
	}
	return items, nil
}
