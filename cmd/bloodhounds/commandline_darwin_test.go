// ABOUTME: Tests status and suppress through run, as tests/test_status.py and test_diff.py ran the command line: the real
// ABOUTME: clock, the data folder made private or refused, and state files that are not UTF-8 refused and left as they were.

//go:build darwin

package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"claude-bloodhounds/internal/fakemac"
	"claude-bloodhounds/internal/snapshot"
)

// commandLine runs the command line args through run with env, and returns its exit code, stdout and stderr.
func commandLine(env map[string]string, args ...string) (int, string, string) {
	var stdout, stderr bytes.Buffer
	code := run(args, env, &bytes.Buffer{}, &stdout, &stderr)
	return code, stdout.String(), stderr.String()
}

func shell(t *testing.T, argv ...string) {
	t.Helper()
	if out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %v: %s", argv, err, out)
	}
}

// test_diff.py:70 runs suppress through the command line, so the rule ends days from the real clock.
func TestSuppressEndsTheRuleDaysFromTheRealClock(t *testing.T) {
	mac := fakemac.New(t)
	mac.Respond("launchctl", "print system/com.openssh.sshd", fakemac.Response{Out: sshLoaded})
	data, env := scanned(t, mac, scanTime)

	code, stdout, stderr := commandLine(env, "suppress", "sharing:remote_login", "--reason", "used for backups", "--days", "2")

	if code != 0 || stderr != "" {
		t.Fatalf("suppress = %d, stderr %q; want 0, \"\"", code, stderr)
	}
	rule, _ := rules(t, data)["sharing:remote_login"].(map[string]any)
	until, _ := rule["until"].(string)
	if rule["reason"] != "used for backups" {
		t.Errorf("the rule's reason = %v, want \"used for backups\"", rule["reason"])
	}
	if want := "bloodhounds: sharing:remote_login suppressed until " + until + ".\n"; stdout != want {
		t.Errorf("suppress printed %q, want %q", stdout, want)
	}
	ends, err := snapshot.ParseTime(until)
	if err != nil {
		t.Fatalf("the rule's until %q: %v", until, err)
	}
	if off := ends.Sub(time.Now().Add(48 * time.Hour)); off < -2*time.Minute || off > 2*time.Minute {
		t.Errorf("the rule ends at %s, %v from 2 days after now; want within 2 minutes", until, off)
	}
}

// test_status.py:135-165 runs status through the command line on a data folder it must make private, and on ones it
// cannot use, which exit 2 with nothing on stdout.
func TestStatusMakesTheDataFolderPrivateAndRefusesOneItCannot(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	if err := os.Mkdir(data, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(data, 0o755); err != nil {
		t.Fatal(err)
	}
	shell(t, "/bin/chmod", "+a", "everyone allow list,search", data)
	env := map[string]string{"BLOODHOUNDS_DATA_DIR": data, "HOME": filepath.Join(root, "home")}

	code, _, stderr := commandLine(env, "status")

	if code != 0 || stderr != "" {
		t.Errorf("status = %d, stderr %q; want 0, \"\"", code, stderr)
	}
	info, err := os.Stat(data)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o700 {
		t.Errorf("the data folder's mode = %#o, want 0700", mode)
	}
	out, err := exec.Command("/bin/ls", "-led", data).Output()
	if err != nil {
		t.Fatal(err)
	}
	if entries := strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")[1:]; len(entries) != 0 {
		t.Errorf("the data folder's access control list entries = %q, want none", entries)
	}

	shell(t, "/bin/chmod", "+a", "everyone allow list,search", data)
	t.Cleanup(func() { shell(t, "/usr/bin/chflags", "nouchg", data) })
	shell(t, "/usr/bin/chflags", "uchg", data)
	code, stdout, stderr := commandLine(env, "status")
	shell(t, "/usr/bin/chflags", "nouchg", data)

	want := "bloodhounds: the data folder " + data + " keeps access control list entries after chmod -N, which said: " +
		"chmod: Failed to clear ACL on file " + data + ": Operation not permitted. The daily scan runs code from it, so no one " +
		"else may have access: remove them, or set BLOODHOUNDS_DATA_DIR to another folder.\n"
	if code != 2 || stdout != "" || stderr != want {
		t.Errorf("status = %d, stdout %q, stderr %q; want 2, \"\", %q", code, stdout, stderr, want)
	}

	shared, err := os.Stat("/tmp")
	if err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr = commandLine(map[string]string{"BLOODHOUNDS_DATA_DIR": "/tmp"}, "status")

	want = fmt.Sprintf("bloodhounds: the data folder /tmp belongs to uid %d, not to you (uid %d). The daily scan runs code "+
		"from it, so it must be yours: set BLOODHOUNDS_DATA_DIR to a folder you own.\n", shared.Sys().(*syscall.Stat_t).Uid,
		os.Getuid())
	if code != 2 || stdout != "" || stderr != want {
		t.Errorf("status = %d, stdout %q, stderr %q; want 2, \"\", %q", code, stdout, stderr, want)
	}
	if after, err := os.Stat("/tmp"); err != nil || after.Mode() != shared.Mode() {
		t.Errorf("/tmp's mode after status = %v, %v; want %v unchanged", after.Mode(), err, shared.Mode())
	}
}

// Python read findings.json and suppressions.json as strict UTF-8, so a byte that is not UTF-8 stops status and suppress
// with exit 1. Go's decoder would read it as U+FFFD, and suppress would write that back. A \u escape of half a surrogate
// pair, which Python wrote back as it was, is refused too, and suppressions.json is left as it was.
func TestStatusAndSuppressRefuseAStateFileTheyCannotReadAsPythonDid(t *testing.T) {
	data, env := scanned(t, fakemac.New(t), scanTime)
	findings := filepath.Join(data, "findings.json")
	if err := os.WriteFile(findings, []byte("{\"schema\": 3, \"x\": \"\xff\"}"), 0o600); err != nil {
		t.Fatal(err)
	}
	want := "bloodhounds: " + findings + " is not valid JSON: cannot decode byte 0xff in position 20 as UTF-8\n"
	for _, args := range [][]string{{"status"}, {"suppress", "sharing:remote_login", "--reason", "r", "--days", "2"}} {
		code, stdout, stderr := commandLine(env, args...)

		if code != 1 || stdout != "" || stderr != want {
			t.Errorf("%q = %d, stdout %q, stderr %q; want 1, \"\", %q", args, code, stdout, stderr, want)
		}
	}

	mac := fakemac.New(t)
	mac.Respond("launchctl", "print system/com.openssh.sshd", fakemac.Response{Out: sshLoaded})
	data, env = scanned(t, mac, scanTime)
	path := filepath.Join(data, "suppressions.json")
	cases := []struct{ held, want string }{
		{"{\"posture:x\": {\"reason\": \"a\xffb\", \"until\": \"2026-12-01T00:00:00Z\"}}",
			"is not valid JSON: cannot decode byte 0xff in position 27 as UTF-8"},
		{`{"posture:x": {"reason": "a\ud800b", "until": "2026-12-01T00:00:00Z"}}`,
			`holds \ud800 at position 27, half of a UTF-16 surrogate pair, which claude-bloodhounds cannot keep`},
	}
	for _, c := range cases {
		if err := os.WriteFile(path, []byte(c.held), 0o600); err != nil {
			t.Fatal(err)
		}

		code, stdout, stderr := commandLine(env, "suppress", "sharing:remote_login", "--reason", "r", "--days", "2")

		if want := "bloodhounds: " + path + " " + c.want + "\n"; code != 1 || stdout != "" || stderr != want {
			t.Errorf("suppress with %q held = %d, stdout %q, stderr %q; want 1, \"\", %q", c.held, code, stdout, stderr, want)
		}
		if after, err := os.ReadFile(path); err != nil || string(after) != c.held {
			t.Errorf("suppressions.json after a refused suppress = %q, %v; want %q as it was", after, err, c.held)
		}
	}
}
