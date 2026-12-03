// ABOUTME: Reads the security settings (FileVault, SIP, Gatekeeper, the firewall and its stealth mode), MDM enrollment,
// ABOUTME: system extensions and the sharing services. Output that matches no known shape reads as unknown.
package collect

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"slices"
	"strings"

	"claude-bloodhounds/internal/feeds"
	"claude-bloodhounds/internal/pyvalue"
	"claude-bloodhounds/internal/snapshot"
)

type stateCheck struct {
	pattern *regexp.Regexp
	state   string
}

// posturePatterns says how each setting's output reads; the first matching pattern wins.
var posturePatterns = map[string][]stateCheck{
	"filevault": {
		{pythonPattern(`(?m)^FileVault is On\b`), snapshot.On},
		{pythonPattern(`(?m)^FileVault is Off\b`), snapshot.Off},
	},
	"sip": {
		{pythonPattern(`(?m)status: enabled\.$`), snapshot.On},
		{pythonPattern(`(?m)status: disabled\.$`), snapshot.Off},
	},
	"gatekeeper": {
		{pythonPattern(`(?m)^assessments enabled$`), snapshot.On},
		{pythonPattern(`(?m)^assessments disabled$`), snapshot.Off},
	},
	"firewall": {
		{pythonPattern(`(?m)\(State = [12]\)`), snapshot.On},
		{pythonPattern(`(?m)\(State = 0\)`), snapshot.Off},
	},
	"stealth": {
		{pythonPattern(`(?m)stealth mode is on\b|^Stealth mode enabled`), snapshot.On},
		{pythonPattern(`(?m)stealth mode is off\b|^Stealth mode disabled`), snapshot.Off},
	},
}

var mdmEnrollment = pythonPattern(`(?m)^MDM enrollment: (Yes|No)\b`)

// sharingLabels are the launchd services behind three sharing settings, in the order the scan checks them.
var sharingLabels = []struct{ key, label string }{
	{"remote_login", "com.openssh.sshd"},
	{"screen_sharing", "com.apple.screensharing"},
	{"file_sharing", "com.apple.smbd"},
}

// launchctlNoSuchService is launchctl print's exit code for a service that is not loaded.
const launchctlNoSuchService = 113

func collectPosture(sources Sources, errs *errorList) (map[string]string, error) {
	posture := map[string]string{}
	for _, key := range snapshot.PostureKeys {
		posture[key] = snapshot.Unknown
		collector := "posture." + key
		result, ok, err := command(sources.postureTool(key), collector, errs)
		if err != nil {
			return nil, err
		}
		if !ok {
			continue
		}
		text := pyvalue.Strip(result.Stdout + "\n" + result.Stderr)
		state := ""
		for _, check := range posturePatterns[key] {
			if check.pattern.MatchString(text) {
				state = check.state
				break
			}
		}
		switch {
		// spctl --status exits 1 when Gatekeeper is off.
		case result.Code != 0 && !(key == "gatekeeper" && result.Code == 1 && state == snapshot.Off):
			errs.add(collector, fmt.Sprintf("%s exited %d: %s", key, result.Code, tail(errOrOut(result.Stderr, result.Stdout), tailLimit)))
		case state == "":
			errs.add(collector, "unrecognized output: "+tail(text, tailLimit))
		default:
			posture[key] = state
		}
	}
	return posture, nil
}

func collectManagement(sources Sources, errs *errorList) (snapshot.Management, error) {
	var management snapshot.Management
	answer, ok, err := outputOf(sources.Profiles, "profiles", "management.mdm_enrolled", errs)
	if err != nil {
		return management, err
	}
	if ok {
		if match := mdmEnrollment.FindStringSubmatch(answer.Stdout); match != nil {
			enrolled := match[1] == "Yes"
			management.MDMEnrolled = &enrolled
		} else {
			errs.add("management.mdm_enrolled", "profiles printed no 'MDM enrollment:' line: "+tail(answer.Stdout, tailLimit))
		}
	}
	answer, ok, err = outputOf(sources.SystemExtensions, "systemextensionsctl", "management.system_extensions", errs)
	if err != nil || !ok {
		return management, err
	}
	names, hidden := []string{}, 0
	for _, line := range splitLines(answer.Stdout) {
		fields := strings.Split(line, "\t")
		// Extension rows start with "*" or an empty "enabled" column; the column header starts with "enabled".
		if len(fields) < 6 || (fields[0] != "*" && fields[0] != "") || slices.Contains(names, fields[4]) {
			continue
		}
		if feeds.HidesCharacters(fields[4]) {
			hidden++
		} else {
			names = append(names, fields[4])
		}
	}
	if hidden > 0 {
		count := "1 system extension"
		if hidden > 1 {
			count = fmt.Sprintf("%d system extensions", hidden)
		}
		errs.addPartial("management.system_extensions", "skipped "+count+" whose name holds a control or invisible character")
	}
	management.SystemExtensions = names
	return management, nil
}

// collectSharing reads each launchd sharing service as on exactly when it is loaded: launchctl print exits 0, or 113 when
// it is not loaded. Remote Management is on while its flag file exists.
func collectSharing(sources Sources, errs *errorList) (map[string]string, error) {
	sharing := map[string]string{}
	for _, service := range sharingLabels {
		collector := "sharing." + service.key
		sharing[service.key] = snapshot.Unknown
		result, ok, err := command(sources.Launchctl, collector, errs, "print", "system/"+service.label)
		if err != nil {
			return nil, err
		}
		switch {
		case !ok:
		case result.Code == 0:
			sharing[service.key] = snapshot.On
		case result.Code == launchctlNoSuchService:
			sharing[service.key] = snapshot.Off
		default:
			errs.add(collector, fmt.Sprintf("launchctl print system/%s exited %d: %s", service.label, result.Code,
				tail(errOrOut(result.Stderr, result.Stdout), tailLimit)))
		}
	}
	_, err := os.Stat(sources.ARDFlag)
	var pathErr *fs.PathError
	switch {
	case err == nil:
		sharing["remote_management"] = snapshot.On
	case errors.Is(err, fs.ErrNotExist):
		sharing["remote_management"] = snapshot.Off
	case errors.As(err, &pathErr):
		errs.add("sharing.remote_management", fmt.Sprintf("cannot read %s: %v", sources.ARDFlag, pathErr.Err))
		sharing["remote_management"] = snapshot.Unknown
	default:
		return nil, fmt.Errorf("cannot read %s: %w", sources.ARDFlag, err)
	}
	return sharing, nil
}
