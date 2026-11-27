// ABOUTME: Tests that the guard decides a 256 KB command in under a second of processor time, read as Python's
// ABOUTME: process_time reads it; getrusage is unix-only, so the test builds only there.

//go:build unix

package guard

import (
	"strings"
	"syscall"
	"testing"
	"time"
	"unicode/utf8"
)

func processTime(t *testing.T) time.Duration {
	t.Helper()
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		t.Fatalf("getrusage: %v", err)
	}
	return time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
}

const size = 256 * 1024

// Commands of 256 KB with the shapes that cost the text match most: many stop verbs with no agent name within reach,
// phrases one letter short, and long runs of the characters it drops or folds. The guard must decide each in under 1 s
// of processor time, a tenth of the hook's 10 s timeout, which a guard whose time grows with the square of the length
// overruns.
var large = []struct {
	shape   string
	command string
	reason  string
	deny    bool
}{
	{"many kill verbs and no agent name", strings.Repeat("kill ", size/5), "", false},
	{"kill run together", strings.Repeat("kill", size/4), "", false},
	{"an agent name, then many kill verbs", "jamf " + strings.Repeat("kill;", size/5-1), "", false},
	{"many launchctl stop verbs and no agent name", strings.Repeat("launchctl bootout ", size/18), "", false},
	{"many pkill verbs, then an agent name", strings.Repeat("pkill x ", size/8-1) + "jamf", "stops a security or management agent", true},
	{"many phrases one letter short, then a denied one", strings.Repeat("csrutil disabl ", size/15-1) + "csrutil disable", "disables System Integrity Protection", true},
	{"quotes and backslashes inside a denied phrase", "c" + strings.Repeat("'\"\\`", size/4-4) + "srutil disable", "disables System Integrity Protection", true},
	{"whitespace between the words of a denied phrase", "csrutil" + strings.Repeat(" \t\n", size/3-6) + "disable", "disables System Integrity Protection", true},
	{"a long run of one character", strings.Repeat("k", size), "", false},
}

func TestA256KBCommandIsDecidedInUnderASecondOfProcessorTime(t *testing.T) {
	for _, c := range large {
		t.Run(c.shape, func(t *testing.T) {
			if n := utf8.RuneCountInString(c.command); n > size+32 {
				t.Fatalf("the command has %d characters, more than %d", n, size+32)
			}
			started := processTime(t)
			reason, deny := Verdict(c.command)
			spent := processTime(t) - started
			t.Logf("decided in %v of processor time", spent)
			if spent >= time.Second {
				t.Errorf("took %v of processor time, not under 1s", spent)
			}
			if reason != c.reason || deny != c.deny {
				t.Errorf("Verdict = (%q, %v), want (%q, %v)", reason, deny, c.reason, c.deny)
			}
		})
	}
}
