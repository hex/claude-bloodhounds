// ABOUTME: Reads the macOS version from sw_vers and the updates softwareupdate offers.
// ABOUTME: Output in neither of softwareupdate's two shapes leaves the updates unknown, never empty.
package collect

import (
	"regexp"
	"strings"

	"claude-bloodhounds/internal/feeds"
	"claude-bloodhounds/internal/pyvalue"
	"claude-bloodhounds/internal/snapshot"
)

var (
	swVersField   = pythonPattern(`(?m)^(\w+):\s*(\S.*?)\s*$`)
	updateLabel   = pythonPattern(`(?m)^\* Label: (.+?)\s*$`)
	updateStart   = regexp.MustCompile(`(?m)^\* Label: `)
	updateTitle   = regexp.MustCompile(`Title: (.*?), Version: `)
	updateVersion = regexp.MustCompile(`Version: (.*?), `)
)

const (
	noNewSoftware  = "No new software available"
	hiddenInUpdate = "softwareupdate listed an update whose label, title or version holds a control or invisible character"
)

func collectOS(sources Sources, errs *errorList) (snapshot.OS, error) {
	machine, err := arch()
	if err != nil {
		return snapshot.OS{}, err
	}
	result := snapshot.OS{Arch: machine}
	answer, ok, err := outputOf(sources.SwVers, "sw_vers", "os", errs)
	if !ok || err != nil {
		return result, err
	}
	fields := map[string]string{}
	for _, match := range swVersField.FindAllStringSubmatch(answer.Stdout, -1) {
		fields[match[1]] = match[2]
	}
	version, hasVersion := fields["ProductVersion"]
	build, hasBuild := fields["BuildVersion"]
	if !hasVersion || !hasBuild {
		errs.add("os", "sw_vers printed no ProductVersion or BuildVersion: "+tail(answer.Stdout, tailLimit))
		return result, nil
	}
	result.ProductVersion, result.Build = &version, &build
	return result, nil
}

// collectPendingUpdates returns the updates softwareupdate offers, or nil unless its output is one of the two shapes it
// prints: a list of labels, or "No new software available".
func collectPendingUpdates(sources Sources, errs *errorList) ([]snapshot.Update, error) {
	const collector = "pending_updates"
	answer, ok, err := outputOf(sources.SoftwareUpdate, "softwareupdate", collector, errs)
	if !ok || err != nil {
		return nil, err
	}
	text := answer.Stdout + "\n" + answer.Stderr
	if !updateLabel.MatchString(text) {
		if strings.Contains(text, noNewSoftware) {
			return []snapshot.Update{}, nil
		}
		errs.add(collector, "softwareupdate printed neither updates nor 'No new software available': "+tail(text, tailLimit))
		return nil, nil
	}
	updates := []snapshot.Update{}
	starts := updateStart.FindAllStringIndex(text, -1)
	for i, start := range starts {
		end := len(text)
		if i+1 < len(starts) {
			end = starts[i+1][0]
		}
		block := text[start[1]:end]
		label := ""
		if lines := splitLines(block); len(lines) > 0 {
			label = pyvalue.Strip(lines[0])
		}
		title := updateTitle.FindStringSubmatch(block)
		version := updateVersion.FindStringSubmatch(block)
		if title == nil || version == nil {
			errs.add(collector, "softwareupdate listed "+label+" without a Title and Version")
			return nil, nil
		}
		if feeds.HidesCharacters(label + title[1] + version[1]) {
			errs.add(collector, hiddenInUpdate)
			return nil, nil
		}
		updates = append(updates, snapshot.Update{
			Label:       label,
			Title:       title[1],
			Version:     version[1],
			Restart:     strings.Contains(block, "Action: restart"),
			Recommended: strings.Contains(block, "Recommended: YES"),
		})
	}
	return updates, nil
}
