// ABOUTME: Tests how the collectors run a command: its exit code and output, the HOMEBREW_* settings it gets, and a
// ABOUTME: timeout that kills the command's whole process group, so a child it started does not outlive it.

//go:build unix

package run

import (
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func script(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "tool")
	if err := os.WriteFile(path, []byte("#!/bin/bash\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestACommandGivesItsExitCodeAndBothStreams(t *testing.T) {
	tool := script(t, "printf 'out %s\\n' \"$*\"; printf 'err\\n' >&2; exit 3\n")

	got, err := Command(Tool{Argv: []string{tool, "--list"}, Timeout: 5 * time.Second}, "more")

	want := Result{Code: 3, Stdout: "out --list more\n", Stderr: "err\n"}
	if err != nil || got != want {
		t.Errorf("Command = %+v, %v; want %+v, nil", got, err, want)
	}
}

func TestACommandKilledByASignalGivesTheNegativeSignalNumber(t *testing.T) {
	tool := script(t, "kill -TERM $$\n")

	got, err := Command(Tool{Argv: []string{tool}, Timeout: 5 * time.Second})

	if err != nil || got.Code != -15 {
		t.Errorf("Command = %+v, %v; want code -15, nil", got, err)
	}
}

func TestACommandRunsWithHomebrewsUpdatesHintsAndAnalyticsOff(t *testing.T) {
	t.Setenv("HOMEBREW_NO_AUTO_UPDATE", "0")
	tool := script(t, "env | grep '^HOMEBREW_NO_' | sort\n")

	got, err := Command(Tool{Argv: []string{tool}, Timeout: 5 * time.Second})

	want := "HOMEBREW_NO_ANALYTICS=1\nHOMEBREW_NO_AUTO_UPDATE=1\nHOMEBREW_NO_ENV_HINTS=1\n"
	if err != nil || got.Stdout != want {
		t.Errorf("Command = %+v, %v; want stdout %q", got, err, want)
	}
}

func TestATimeoutKillsTheCommandAndTheChildrenItStarted(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	tool := script(t, "sleep 30 &\necho $! > "+pidFile+"\nwait\n")

	started := time.Now()
	_, err := Command(Tool{Argv: []string{tool, "--list"}, Timeout: time.Second})
	elapsed := time.Since(started)

	var failed *Error
	want := tool + " --list timed out after 1 s"
	if !errors.As(err, &failed) || err.Error() != want {
		t.Fatalf("Command error = %#v, want an *Error %q", err, want)
	}
	if elapsed > 10*time.Second {
		t.Errorf("Command took %v after a 1 s timeout", elapsed)
	}
	text, readErr := os.ReadFile(pidFile)
	if readErr != nil {
		t.Fatal(readErr)
	}
	child, convErr := strconv.Atoi(strings.TrimSpace(string(text)))
	if convErr != nil {
		t.Fatal(convErr)
	}
	deadline := time.Now().Add(5 * time.Second)
	for syscall.Kill(child, 0) == nil {
		if time.Now().After(deadline) {
			syscall.Kill(child, syscall.SIGKILL)
			t.Fatalf("the command's child %d still runs 5 s after the timeout", child)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestACommandThatCannotStartNamesItsPathAndTheOSError(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "absent")

	_, err := Command(Tool{Argv: []string{missing, "status"}, Timeout: 5 * time.Second})

	var failed *Error
	want := missing + " could not start: no such file or directory"
	if !errors.As(err, &failed) || err.Error() != want {
		t.Errorf("Command error = %#v, want an *Error %q", err, want)
	}
}

func TestOutputThatIsNotUTF8IsDecodedAsPythonsReplaceHandlerDoes(t *testing.T) {
	cases := []struct{ in, want string }{
		{"plain", "plain"},
		{"a\xffb", "a\ufffdb"},
		{"a\xe2\x82b", "a\ufffdb"},
		{"a\xe2\x82", "a\ufffd"},
		{"\xed\xa0\x80", "\ufffd\ufffd\ufffd"},
		{"\xf0\x9f\x98", "\ufffd"},
		{"\xf4\x90\x80\x80", "\ufffd\ufffd\ufffd\ufffd"},
		{"\xc0\xaf", "\ufffd\ufffd"},
		{"\xe0\x80\x80", "\ufffd\ufffd\ufffd"},
		{"\xf0\x9f\x98\x80", "\U0001F600"},
	}
	for _, c := range cases {
		if got := decode([]byte(c.in)); got != c.want {
			t.Errorf("decode(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
