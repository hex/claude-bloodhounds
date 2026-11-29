// ABOUTME: Tests that a lock the kernel will not take is an error naming the lock, not a busy scan or a silent pass.
// ABOUTME: Darwin only: it uses a FIFO, which macOS refuses to flock and Linux does not.
package store

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"
)

func TestALockTheKernelWillNotTakeIsAnErrorNamingTheLockAndNotABusyScan(t *testing.T) {
	data := t.TempDir()
	for _, name := range []string{"scan.lock", "suppressions.lock"} {
		if err := syscall.Mkfifo(filepath.Join(data, name), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	ran := false
	work := func() error { ran = true; return nil }

	for _, lock := range []struct {
		name string
		take func(string, func() error) error
	}{{"scan.lock", ScanLock}, {"suppressions.lock", SuppressLock}} {
		err := lock.take(data, work)

		var busy *ScanBusyError
		want := "cannot lock " + data + "/" + lock.name + ": operation not supported"
		if errors.As(err, &busy) || !errors.Is(err, syscall.ENOTSUP) || err.Error() != want {
			t.Errorf("taking %s = %#v, want an ENOTSUP error %q", lock.name, err, want)
		}
	}
	if ran {
		t.Error("the work ran without the lock")
	}
}
