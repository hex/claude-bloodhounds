// ABOUTME: Tests the scan lock, which refuses a second scan at once, and the suppress lock, which makes a second
// ABOUTME: writer of suppressions.json wait. Each holder in a test takes the lock on its own descriptor.

//go:build unix

package store

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"testing"
	"time"
)

func TestASecondScanIsRefusedAtOnceWhileTheFirstHoldsTheScanLock(t *testing.T) {
	data := t.TempDir()
	lock := filepath.Join(data, "scan.lock")

	err := ScanLock(data, func() error {
		second := ScanLock(data, func() error {
			t.Error("the second scan ran while the first held the lock")
			return nil
		})
		var busy *ScanBusyError
		want := "bloodhounds: another scan is already running (it holds " + lock + "). Wait for it to finish."
		if !errors.As(second, &busy) || second.Error() != want {
			t.Errorf("second ScanLock = %#v, want a *ScanBusyError %q", second, want)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("first ScanLock: %v", err)
	}

	ran := false
	if err := ScanLock(data, func() error { ran = true; return nil }); err != nil || !ran {
		t.Errorf("ScanLock after the first scan ended = %v, ran %v; want nil, true", err, ran)
	}
}

// hold takes an exclusive flock on path on a descriptor of the test's own and returns the function that lets go of it,
// which also runs when the test ends.
func hold(t *testing.T, path string) func() {
	t.Helper()
	handle, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(handle.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	var once sync.Once
	release := func() {
		once.Do(func() {
			if err := handle.Close(); err != nil {
				t.Error(err)
			}
		})
	}
	t.Cleanup(release)
	return release
}

func TestTheSuppressLockWaitsForItsHolder(t *testing.T) {
	data := t.TempDir()
	release := hold(t, filepath.Join(data, "suppressions.lock"))
	ran := false
	done := make(chan error, 1)

	go func() { done <- SuppressLock(data, func() error { ran = true; return nil }) }()

	select {
	case err := <-done:
		t.Fatalf("SuppressLock returned %v while the test held suppressions.lock", err)
	case <-time.After(time.Second):
	}
	release()
	select {
	case err := <-done:
		if err != nil || !ran {
			t.Errorf("SuppressLock = %v, ran %v; want nil, true", err, ran)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("SuppressLock had not returned 10 s after the test let go of suppressions.lock")
	}
}

func TestTwoWritersUnderTheSuppressLockKeepBothRules(t *testing.T) {
	data := t.TempDir()
	path := filepath.Join(data, "suppressions.json")
	release := hold(t, filepath.Join(data, "suppressions.lock"))
	// addRule reads the rules, waits long enough for the other writer to read the same file, and writes them back with
	// its own added, so a lock that does not exclude the other writer loses one rule.
	addRule := func(fingerprint string) error {
		return SuppressLock(data, func() error {
			rules := map[string]string{}
			if text, err := os.ReadFile(path); err == nil {
				if err := json.Unmarshal(text, &rules); err != nil {
					return err
				}
			} else if !os.IsNotExist(err) {
				return err
			}
			time.Sleep(200 * time.Millisecond)
			rules[fingerprint] = "accepted"
			text, err := json.Marshal(rules)
			if err != nil {
				return err
			}
			return WriteText(path, string(text))
		})
	}
	done := make(chan error, 2)

	go func() { done <- addRule("sharing:remote_login") }()
	go func() { done <- addRule("posture:firewall:off") }()
	time.Sleep(200 * time.Millisecond)
	release()
	for range 2 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}

	text, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want := `{"posture:firewall:off":"accepted","sharing:remote_login":"accepted"}`
	if string(text) != want {
		t.Errorf("suppressions.json = %s, want %s", text, want)
	}
}
