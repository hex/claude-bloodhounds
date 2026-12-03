// ABOUTME: Tests the scan command on a fake Mac with unreachable feeds: its summary line, a second scan refused while one
// ABOUTME: runs (tests/test_lock.py), and a malformed suppressions.json that stops it before it collects.

//go:build darwin

package main

import (
	"bytes"
	"errors"
	"net/http"
	"os"
	"path/filepath"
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
		OSV:      "https://feeds.example/osv/",
		Client:   &http.Client{Transport: unreachable{}},
	}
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
	// The first scan holds the lock until the test releases its update check, so no sleep races a loaded machine. The
	// test learns the scan holds the lock from the check having run, which happens under the lock: a probe taking the
	// flock itself could take it between the scan's open and its flock, and make the first scan the busy one.
	release := mac.HoldFixed("softwareupdate")
	first := make(chan error, 1)
	go func() {
		_, err := scan.Run(data, mac.Sources, scanTime, downFeeds())
		first <- err
	}()
	deadline := time.Now().Add(2 * time.Minute)
	for !mac.Called("softwareupdate") {
		if time.Now().After(deadline) {
			t.Fatal("the first scan had not run softwareupdate 2 minutes later")
		}
		select {
		case err := <-first:
			t.Fatalf("the first scan ended before it ran softwareupdate: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
	}
	lock := filepath.Join(data, "scan.lock")
	// The second scan has a Mac of its own that holds nothing, so a lock that let it in ends it with a code, not a wait.
	second := fakemac.New(t)
	var stdout, stderr bytes.Buffer

	code := scanCommand(nil, map[string]string{"PATH": "/usr/bin:/bin", "BLOODHOUNDS_DATA_DIR": data,
		"HOME": filepath.Join(root, "home")}, &stdout, &stderr, second.Sources, scanTime, downFeeds())

	want := "bloodhounds: another scan is already running (it holds " + lock + "). Wait for it to finish.\n"
	if code != 3 || stdout.String() != "" || stderr.String() != want {
		t.Errorf("second scan = %d, stdout %q, stderr %q; want 3, \"\", %q", code, stdout.String(), stderr.String(), want)
	}
	release()
	select {
	case err := <-first:
		if err != nil {
			t.Fatalf("first scan: %v", err)
		}
	case <-time.After(2 * time.Minute):
		t.Fatal("the first scan had not ended 2 minutes after its update check was released")
	}
	if _, err := os.Stat(filepath.Join(data, "findings.json")); err != nil {
		t.Errorf("findings.json after the first scan: %v", err)
	}
	if _, err := scan.Run(data, mac.Sources, scanTime, downFeeds()); err != nil {
		t.Errorf("a scan after the first ended: %v", err)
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
