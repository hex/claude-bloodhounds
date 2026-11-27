// ABOUTME: Reads the processor time this process has used, user and system together, as Python's process_time does.
// ABOUTME: The guard's timing test measures with it.

//go:build unix

package guard

import (
	"syscall"
	"testing"
	"time"
)

func processTime(t *testing.T) time.Duration {
	t.Helper()
	var usage syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &usage); err != nil {
		t.Fatalf("getrusage: %v", err)
	}
	return time.Duration(usage.Utime.Nano() + usage.Stime.Nano())
}
