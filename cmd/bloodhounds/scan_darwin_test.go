// ABOUTME: Tests the scan command on a fake Mac with unreachable feeds: its summary line, a second scan refused while one
// ABOUTME: runs (tests/test_lock.py), and a malformed suppressions.json or a Zero Wire cache that stops it before it collects.

//go:build darwin

package main

import (
	"bytes"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"syscall"
	"testing"
	"time"

	"claude-bloodhounds/internal/fakemac"
	"claude-bloodhounds/internal/feeds"
	"claude-bloodhounds/internal/scan"
)

var scanTime = time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)

func TestMain(m *testing.M) {
	fakemac.Main(m)
}

type unreachable struct{}

func (unreachable) RoundTrip(*http.Request) (*http.Response, error) {
	return nil, errors.New("connection refused")
}

func downFeeds() feeds.Endpoints {
	return feeds.Endpoints{
		KEV:      "https://feeds.example/kev",
		EPSS:     "https://feeds.example/epss",
		ZeroWire: "https://feeds.example/zero-wire",
		Client:   &http.Client{Transport: unreachable{}},
	}
}

// lockIsHeld reports whether some descriptor holds an exclusive flock on path, by trying one of its own.
func lockIsHeld(t *testing.T, path string) bool {
	t.Helper()
	handle, err := os.OpenFile(path, os.O_RDWR, 0)
	if errors.Is(err, os.ErrNotExist) {
		return false
	}
	if err != nil {
		t.Fatal(err)
	}
	defer handle.Close()
	err = syscall.Flock(int(handle.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return true
	}
	if err != nil {
		t.Fatal(err)
	}
	return false
}

func TestTheScanPrintsTheSummaryLineWithTheReportUnderHomeAsTilde(t *testing.T) {
	home := filepath.Join(t.TempDir(), "home")
	data := filepath.Join(home, "data")
	mac := fakemac.New(t)
	var stdout, stderr bytes.Buffer

	code := scanCommand(nil, map[string]string{"BLOODHOUNDS_DATA_DIR": data, "HOME": home + "/"}, &stdout, &stderr,
		mac.Sources, scanTime, downFeeds())

	want := "bloodhounds: open findings 0 critical, 0 high, 0 medium, 0 low, 1 info; 1 new, 0 resolved, 0 suppressed. " +
		"KEV unavailable, 0 new KEV entries. Report: ~/data/report.md\n"
	if code != 0 || stdout.String() != want || stderr.String() != "" {
		t.Errorf("scan = %d, stdout %q, stderr %q; want 0, %q, \"\"", code, stdout.String(), stderr.String(), want)
	}
}

func TestTheScanTakesNoArguments(t *testing.T) {
	mac := fakemac.New(t)
	var stdout, stderr bytes.Buffer

	code := scanCommand([]string{"--now"}, map[string]string{"BLOODHOUNDS_DATA_DIR": t.TempDir()}, &stdout, &stderr,
		mac.Sources, scanTime, downFeeds())

	if code != 2 || stdout.String() != "" || stderr.String() != usage+"\n" {
		t.Errorf("scan --now = %d, stdout %q, stderr %q; want 2, \"\", the usage", code, stdout.String(), stderr.String())
	}
	if calls := mac.Calls(); calls != nil {
		t.Errorf("the fake Mac ran %q", calls)
	}
}

func TestASecondScanExits3WhileTheFirstRuns(t *testing.T) {
	root := t.TempDir()
	data := filepath.Join(root, "data")
	if err := os.Mkdir(data, 0o700); err != nil {
		t.Fatal(err)
	}
	mac := fakemac.New(t)
	mac.RespondFixed("softwareupdate", fakemac.Response{Err: "No new software available.\n", Sleep: "4"})
	first := make(chan error, 1)
	go func() {
		_, err := scan.Run(data, mac.Sources, scanTime, downFeeds())
		first <- err
	}()
	lock := filepath.Join(data, "scan.lock")
	deadline := time.Now().Add(5 * time.Second)
	for !lockIsHeld(t, lock) && time.Now().Before(deadline) {
		time.Sleep(50 * time.Millisecond)
	}
	if !lockIsHeld(t, lock) {
		t.Fatal("the first scan never took the lock")
	}
	var stdout, stderr bytes.Buffer

	code := scanCommand(nil, map[string]string{"PATH": "/usr/bin:/bin", "BLOODHOUNDS_DATA_DIR": data,
		"HOME": filepath.Join(root, "home")}, &stdout, &stderr, mac.Sources, scanTime, downFeeds())

	want := "bloodhounds: another scan is already running (it holds " + lock + "). Wait for it to finish.\n"
	if code != 3 || stdout.String() != "" || stderr.String() != want {
		t.Errorf("second scan = %d, stdout %q, stderr %q; want 3, \"\", %q", code, stdout.String(), stderr.String(), want)
	}
	select {
	case err := <-first:
		if err != nil {
			t.Fatalf("first scan: %v", err)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the first scan had not ended 30 s later")
	}
	if _, err := os.Stat(filepath.Join(data, "findings.json")); err != nil {
		t.Errorf("findings.json after the first scan: %v", err)
	}
	if _, err := scan.Run(data, mac.Sources, scanTime, downFeeds()); err != nil {
		t.Errorf("a scan after the first ended: %v", err)
	}
}

// folderState is each file in the folder with its content and modification time.
func folderState(t *testing.T, folder string) map[string]string {
	t.Helper()
	entries, err := os.ReadDir(folder)
	if err != nil {
		t.Fatal(err)
	}
	state := map[string]string{}
	for _, entry := range entries {
		path := filepath.Join(folder, entry.Name())
		text, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		state[entry.Name()] = info.ModTime().String() + "\n" + string(text)
	}
	return state
}

func TestAZeroWireCacheThisBuildCannotReadStopsTheScanBeforeCollecting(t *testing.T) {
	data := filepath.Join(t.TempDir(), "data")
	env := map[string]string{"BLOODHOUNDS_DATA_DIR": data}
	if code := scanCommand(nil, env, &bytes.Buffer{}, &bytes.Buffer{}, fakemac.New(t).Sources, scanTime, downFeeds()); code != 0 {
		t.Fatalf("first scan = %d, want 0", code)
	}
	if err := os.WriteFile(filepath.Join(data, "zero_wire.json"), []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := folderState(t, data)
	mac := fakemac.New(t)
	var stdout, stderr bytes.Buffer

	code := scanCommand(nil, env, &stdout, &stderr, mac.Sources, scanTime.Add(time.Hour), downFeeds())

	want := "bloodhounds: this build cannot read the feed cache " + data + "/zero_wire.json yet, so the scan stops\n"
	if code != 1 || stdout.String() != "" || stderr.String() != want {
		t.Errorf("scan = %d, stdout %q, stderr %q; want 1, \"\", %q", code, stdout.String(), stderr.String(), want)
	}
	if calls := mac.Calls(); calls != nil {
		t.Errorf("the fake Mac ran %q", calls)
	}
	if after := folderState(t, data); !reflect.DeepEqual(after, before) {
		t.Errorf("the data folder changed:\n%q\nwas\n%q", after, before)
	}
}

func TestAMalformedSuppressionsFileStopsTheScanBeforeCollecting(t *testing.T) {
	t.Chdir(t.TempDir())
	if err := os.Mkdir("data", 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile("data/suppressions.json", []byte("[]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	mac := fakemac.New(t)
	var stdout, stderr bytes.Buffer

	code := scanCommand(nil, map[string]string{"BLOODHOUNDS_DATA_DIR": "./data"}, &stdout, &stderr, mac.Sources, scanTime, downFeeds())

	// The data folder is named as the user wrote it, joined as Python's os.path.join joins.
	want := "bloodhounds: ./data/suppressions.json must hold an object of fingerprint: {reason, until}\n"
	if code != 1 || stdout.String() != "" || stderr.String() != want {
		t.Errorf("scan = %d, stdout %q, stderr %q; want 1, \"\", %q", code, stdout.String(), stderr.String(), want)
	}
	if calls := mac.Calls(); calls != nil {
		t.Errorf("the fake Mac ran %q", calls)
	}
}
