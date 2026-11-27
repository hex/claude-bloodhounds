// ABOUTME: Tests the data folder check every command that reads or writes the data folder runs first.
// ABOUTME: Ported from tests/test_status.py: made private, refused when it stays shared or another user owns it.
package store

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

func command(t *testing.T, argv ...string) {
	t.Helper()
	if out, err := exec.Command(argv[0], argv[1:]...).CombinedOutput(); err != nil {
		t.Fatalf("%v: %v: %s", argv, err, out)
	}
}

// aclEntries returns the access control list entries ls -led prints under the folder's own line.
func aclEntries(t *testing.T, path string) []string {
	t.Helper()
	out, err := exec.Command("/bin/ls", "-led", path).Output()
	if err != nil {
		t.Fatalf("ls -led %s: %v", path, err)
	}
	return strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")[1:]
}

func statOf(t *testing.T, path string) *syscall.Stat_t {
	t.Helper()
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	return info.Sys().(*syscall.Stat_t)
}

func TestTheDataFolderComesFromTheFirstNonEmptyVariableAndIsCreatedPrivate(t *testing.T) {
	root := t.TempDir()
	first, second := filepath.Join(root, "first", "data"), filepath.Join(root, "second", "data")

	got, err := DataDir(map[string]string{"BLOODHOUNDS_DATA_DIR": "", "CLAUDE_PLUGIN_DATA": second})
	if err != nil || got != second {
		t.Fatalf("DataDir = %q, %v; want %q, nil", got, err, second)
	}
	got, err = DataDir(map[string]string{"BLOODHOUNDS_DATA_DIR": first, "CLAUDE_PLUGIN_DATA": second})
	if err != nil || got != first {
		t.Fatalf("DataDir = %q, %v; want %q, nil", got, err, first)
	}
	for _, folder := range []string{first, second} {
		if mode := statOf(t, folder).Mode & 0o7777; mode != 0o700 {
			t.Errorf("%s mode = %#o, want 0700", folder, mode)
		}
	}

	_, err = DataDir(map[string]string{"BLOODHOUNDS_DATA_DIR": "", "CLAUDE_PLUGIN_DATA": ""})
	var usage *UsageError
	want := "bloodhounds: no data folder. Set BLOODHOUNDS_DATA_DIR, or run it from Claude Code, which sets CLAUDE_PLUGIN_DATA."
	if !errors.As(err, &usage) || err.Error() != want {
		t.Errorf("DataDir error = %#v, want a *UsageError %q", err, want)
	}
}

func TestTheDataFolderIsMadePrivateAndOneOwnedByAnotherUserRefused(t *testing.T) {
	data := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(data, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(data, 0o755); err != nil {
		t.Fatal(err)
	}
	command(t, "/bin/chmod", "+a", "everyone allow list,search", data)

	got, err := DataDir(map[string]string{"BLOODHOUNDS_DATA_DIR": data})

	if err != nil || got != data {
		t.Fatalf("DataDir = %q, %v; want %q, nil", got, err, data)
	}
	if mode := statOf(t, data).Mode & 0o7777; mode != 0o700 {
		t.Errorf("mode = %#o, want 0700", mode)
	}
	if entries := aclEntries(t, data); len(entries) != 0 {
		t.Errorf("ACL entries = %q, want none", entries)
	}

	command(t, "/bin/chmod", "+a", "everyone allow list,search", data)
	t.Cleanup(func() { command(t, "/usr/bin/chflags", "nouchg", data) })
	command(t, "/usr/bin/chflags", "uchg", data)
	_, err = DataDir(map[string]string{"BLOODHOUNDS_DATA_DIR": data})
	command(t, "/usr/bin/chflags", "nouchg", data)

	var usage *UsageError
	if !errors.As(err, &usage) {
		t.Fatalf("DataDir error = %#v, want a *UsageError", err)
	}
	want := "bloodhounds: the data folder " + data + " keeps access control list entries after chmod -N, which said: " +
		"chmod: Failed to clear ACL on file " + data + ": Operation not permitted. The daily scan runs code from it, so no one " +
		"else may have access: remove them, or set BLOODHOUNDS_DATA_DIR to another folder."
	if err.Error() != want {
		t.Errorf("error =\n%s\nwant\n%s", err, want)
	}

	shared := statOf(t, "/tmp")
	_, err = DataDir(map[string]string{"BLOODHOUNDS_DATA_DIR": "/tmp"})

	if !errors.As(err, &usage) {
		t.Fatalf("DataDir error = %#v, want a *UsageError", err)
	}
	want = fmt.Sprintf("bloodhounds: the data folder /tmp belongs to uid %d, not to you (uid %d). The daily scan runs code from it, "+
		"so it must be yours: set BLOODHOUNDS_DATA_DIR to a folder you own.", shared.Uid, os.Getuid())
	if err.Error() != want {
		t.Errorf("error =\n%s\nwant\n%s", err, want)
	}
	if mode := statOf(t, "/tmp").Mode; mode != shared.Mode {
		t.Errorf("/tmp mode = %#o, want %#o unchanged", mode, shared.Mode)
	}
}
