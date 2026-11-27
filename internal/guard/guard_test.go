// ABOUTME: Tests that the guard denies a command naming an action that switches off a protection or stops an agent.
// ABOUTME: Ported from tests/test_guard.py; the cases that run through the command line live in cmd/bloodhounds.
package guard

import (
	"fmt"
	"strings"
	"testing"
)

// Python's str.split() and its regular expressions read characters, not bytes, and the guard folds only ASCII letters.
// U+001C and U+001F split words in Python but not under Go's unicode.IsSpace; U+00A0, U+3000 and U+2029 split words
// under both; U+200B splits them under neither. U+212A would become k under strings.ToLower, and a byte count would
// read each é as two characters of the 200 that may stand between kill and an agent's name.
func TestTextIsReadAsPythonReadsIt(t *testing.T) {
	cases := []struct {
		command string
		reason  string
		deny    bool
	}{
		{"csrutil\x1cdisable", "disables System Integrity Protection", true},
		{"csrutil\x1fdisable", "disables System Integrity Protection", true},
		{"csrutil\u00a0disable", "disables System Integrity Protection", true},
		{"csrutil\u3000\u2029 disable", "disables System Integrity Protection", true},
		{"csrutil\u200bdisable", "", false},
		{"\u212aill jamf", "", false},
		{"kill" + strings.Repeat("\u00e9", 200) + "jamf", "stops a security or management agent", true},
		{"kill" + strings.Repeat("\u00e9", 201) + "jamf", "", false},
	}
	for _, c := range cases {
		t.Run(c.command, func(t *testing.T) {
			if reason, deny := Verdict(c.command); reason != c.reason || deny != c.deny {
				t.Errorf("Verdict = (%q, %v), want (%q, %v)", reason, deny, c.reason, c.deny)
			}
		})
	}
}

// pythonSpaces lists every character Python's str.split() splits on (those for which str.isspace() is true), written
// out from Python's Unicode database rather than derived from the guard's own set.
var pythonSpaces = []rune{
	0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x85, 0xa0, 0x1680,
	0x2000, 0x2001, 0x2002, 0x2003, 0x2004, 0x2005, 0x2006, 0x2007, 0x2008, 0x2009, 0x200a,
	0x2028, 0x2029, 0x202f, 0x205f, 0x3000,
}

// Each Python whitespace character, twice, separates the words of a denied phrase; the characters on either side of
// the range U+2000 to U+200A do not.
func TestEachCharacterPythonSplitsOnSeparatesWords(t *testing.T) {
	for _, r := range pythonSpaces {
		t.Run(fmt.Sprintf("U+%04X", r), func(t *testing.T) {
			command := "csrutil" + string(r) + string(r) + "disable"
			want := "disables System Integrity Protection"
			if reason, deny := Verdict(command); reason != want || !deny {
				t.Errorf("Verdict = (%q, %v), want (%q, true)", reason, deny, want)
			}
		})
	}
	for _, r := range []rune{0x1fff, 0x200b} {
		t.Run(fmt.Sprintf("U+%04X", r), func(t *testing.T) {
			if reason, deny := Verdict("csrutil" + string(r) + "disable"); reason != "" || deny {
				t.Errorf("Verdict = (%q, %v), want (\"\", false)", reason, deny)
			}
		})
	}
}

func TestEveryASCIICapitalIsLowered(t *testing.T) {
	const want = "abcdefghijklmnopqrstuvwxyz"
	if got := normalise("ABCDEFGHIJKLMNOPQRSTUVWXYZ"); got != want {
		t.Errorf("normalise = %q, want %q", got, want)
	}
}

// Each stop verb before an agent's name, and kill before each agent's name, is denied. No command holds a second verb
// or a second name, so each one alone carries the match.
func TestEachStopVerbAndAgentNameIsDenied(t *testing.T) {
	for _, command := range []string{
		"launchctl bootout system/com.jamf.management.daemon",
		"launchctl unload /Library/LaunchDaemons/com.jamf.management.daemon.plist",
		"launchctl remove com.jamf.management.daemon",
		"launchctl disable system/com.jamf.management.daemon",
		"kill 123 # jamf",
		"pkill -f falcond",
		"pkill -f CrowdStrike",
		"pkill -f JumpCloud",
		"pkill -f jcagent",
	} {
		t.Run(command, func(t *testing.T) {
			if reason, deny := Verdict(command); reason != agentReason || !deny {
				t.Errorf("Verdict = (%q, %v), want (%q, true)", reason, deny, agentReason)
			}
		})
	}
}
