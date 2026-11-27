// ABOUTME: Decides whether a Bash command names an action that switches off a macOS protection or stops a security agent.
// ABOUTME: The PreToolUse guard denies such a command; it matches text and reads no shell syntax.

// Package guard matches the text of a command against a list of phrases. It drops quotes, backquotes and backslashes,
// folds each run of whitespace to one space and ASCII letters to lowercase, then looks for the phrases anywhere in what
// is left. So it also denies a harmless command that only mentions one, such as a search or a commit message, and it
// misses a command assembled at run time. It is a guardrail against a mistaken command, not a sandbox: SECURITY.md
// lists what gets past it.
package guard

import (
	"regexp"
	"strings"
)

// phrases holds each phrase as it reads once normalised, and what the action does.
var phrases = []struct{ phrase, what string }{
	{"csrutil disable", "disables System Integrity Protection"},
	{"csrutil authenticated-root disable", "disables System Integrity Protection"},
	{"spctl --master-disable", "turns off Gatekeeper"},
	{"spctl --global-disable", "turns off Gatekeeper"},
	{"spctl kext-consent disable", "turns off user approval of kernel extensions"},
	{"fdesetup disable", "turns off FileVault"},
	{"profiles remove", "removes configuration profiles"},
	{"profiles -r", "removes configuration profiles"},
	{"profiles -d", "removes configuration profiles"},
	{"jamf removeframework", "removes the Jamf management framework"},
	{"socketfilterfw --setglobalstate off", "turns off the application firewall"},
	{"socketfilterfw --setglobalstate=off", "turns off the application firewall"},
	{"systemextensionsctl uninstall", "uninstalls a system extension"},
	{"falconctl unload", "unloads the CrowdStrike Falcon sensor"},
	{"falconctl uninstall", "uninstalls the CrowdStrike Falcon sensor"},
}

// stopsAnAgent matches a launchctl stop verb, or kill anywhere (which covers pkill, killall and launchctl kill, and a
// kill glued to text before it), followed within 200 characters by the name of an EDR or MDM agent (falcon also covers
// falcond and falconctl).
var stopsAnAgent = regexp.MustCompile(
	`(?:launchctl (?:bootout|unload|remove|disable)|kill)[^\n]{0,200}?(?:falcon|crowdstrike|jamf|jumpcloud|jcagent)`)

const agentReason = "stops a security or management agent"

// dropsAndLowers removes quotes, backquotes and backslashes and turns ASCII capitals into lowercase letters.
var dropsAndLowers = strings.NewReplacer(
	"'", "", "\"", "", "`", "", "\\", "",
	"A", "a", "B", "b", "C", "c", "D", "d", "E", "e", "F", "f", "G", "g", "H", "h", "I", "i", "J", "j", "K", "k",
	"L", "l", "M", "m", "N", "n", "O", "o", "P", "p", "Q", "q", "R", "r", "S", "s", "T", "t", "U", "u", "V", "v",
	"W", "w", "X", "x", "Y", "y", "Z", "z",
)

// isPythonSpace reports whether Python's str.split() splits on r: Unicode's White_Space characters and the four
// ASCII separators U+001C to U+001F, which Python counts as whitespace and Go's unicode.IsSpace does not.
func isPythonSpace(r rune) bool {
	switch r {
	case '\t', '\n', '\v', '\f', '\r', 0x1c, 0x1d, 0x1e, 0x1f, ' ', 0x85, 0xa0, 0x1680,
		0x2028, 0x2029, 0x202f, 0x205f, 0x3000:
		return true
	}
	return r >= 0x2000 && r <= 0x200a
}

// normalise returns the command without quotes, backquotes or backslashes, its whitespace runs folded to one space,
// in ASCII lowercase. env -S reads \_ as a space, so it becomes one first.
func normalise(command string) string {
	text := dropsAndLowers.Replace(strings.ReplaceAll(command, "\\_", " "))
	return strings.Join(strings.FieldsFunc(text, isPythonSpace), " ")
}

// Verdict says what the action the command names does, as the reason to deny it, and whether to deny it.
func Verdict(command string) (reason string, deny bool) {
	text := normalise(command)
	for _, p := range phrases {
		if strings.Contains(text, p.phrase) {
			return p.what, true
		}
	}
	if stopsAnAgent.MatchString(text) {
		return agentReason, true
	}
	return "", false
}
