// ABOUTME: Tests how a command's error becomes its exit code and its line on stderr, as cli.py's handlers did.
// ABOUTME: The exits and messages are those tests/test_status.py and tests/test_lock.py read through the command line.
package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"claude-bloodhounds/internal/store"
)

func TestASecondScanExits3NamingTheHeldLockOnStderr(t *testing.T) {
	data := t.TempDir()
	var stderr bytes.Buffer
	code := -1

	err := store.ScanLock(data, func() error {
		code = failure(store.ScanLock(data, func() error { return nil }), &stderr)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}

	want := "bloodhounds: another scan is already running (it holds " + data + "/scan.lock). Wait for it to finish.\n"
	if code != 3 || stderr.String() != want {
		t.Errorf("failure = %d, %q; want 3, %q", code, stderr.String(), want)
	}
}

func TestARefusedDataFolderExits2WithItsMessageOnStderr(t *testing.T) {
	info, err := os.Stat("/tmp")
	if err != nil {
		t.Fatal(err)
	}
	owner := info.Sys().(*syscall.Stat_t).Uid
	_, err = store.DataDir(map[string]string{"BLOODHOUNDS_DATA_DIR": "/tmp"}, "")
	var stderr bytes.Buffer

	code := failure(err, &stderr)

	want := fmt.Sprintf("bloodhounds: the data folder /tmp belongs to uid %d, not to you (uid %d). The daily scan runs code "+
		"from it, so it must be yours: set BLOODHOUNDS_DATA_DIR to a folder you own.\n", owner, os.Getuid())
	if code != 2 || stderr.String() != want {
		t.Errorf("failure = %d, %q; want 2, %q", code, stderr.String(), want)
	}
}

func TestAMalformedStateFileAndAnOSErrorExit1(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "gone", "report.md")
	cases := []struct {
		err  error
		want string
	}{
		{&store.DataError{Message: "bloodhounds: /data/findings.json is not valid JSON: unexpected end of JSON input"},
			"bloodhounds: /data/findings.json is not valid JSON: unexpected end of JSON input\n"},
		{store.WriteText(missing, "# Report\n"),
			fmt.Sprintf("bloodhounds: open %s.%d.partial: no such file or directory\n", missing, os.Getpid())},
	}
	for _, c := range cases {
		var stderr bytes.Buffer

		code := failure(c.err, &stderr)

		if code != 1 || stderr.String() != c.want {
			t.Errorf("failure(%v) = %d, %q; want 1, %q", c.err, code, stderr.String(), c.want)
		}
	}
}
