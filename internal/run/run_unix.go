// ABOUTME: Runs one read-only command for a collector, with a timeout, in a session of its own.
// ABOUTME: A timeout kills the command's whole process group, so a child it started cannot outlive the scan.

//go:build unix

package run

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Tool is a command a collector runs: its path and fixed arguments, and how long it may run.
type Tool struct {
	Argv    []string
	Timeout time.Duration
}

// Result is how a command ended: its exit code, or the negative signal number when a signal ended it, as Python's
// subprocess gives it, and its output decoded as UTF-8 with each invalid sequence replaced.
type Result struct {
	Code   int
	Stdout string
	Stderr string
}

// Error is a command that could not start or ran past its timeout. Its message names the command.
type Error struct {
	Message string
}

func (e *Error) Error() string { return e.Message }

// homebrewQuiet keeps brew from updating itself before it answers, from printing hints, and from sending analytics.
var homebrewQuiet = []string{"HOMEBREW_NO_AUTO_UPDATE=1", "HOMEBREW_NO_ENV_HINTS=1", "HOMEBREW_NO_ANALYTICS=1"}

// Command runs the tool with args after its fixed arguments, stdin from /dev/null, in a new session, with this process's
// environment plus homebrewQuiet. It waits for the command to end, or kills its process group at the timeout.
func Command(tool Tool, args ...string) (Result, error) {
	argv := append(append([]string{}, tool.Argv...), args...)
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(), homebrewQuiet...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return Result{}, &Error{fmt.Sprintf("%s could not start: %s", argv[0], osText(err))}
	}
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	timer := time.NewTimer(tool.Timeout)
	defer timer.Stop()
	var waitErr error
	select {
	case waitErr = <-done:
	case <-timer.C:
		// The session leader's pid is its process group id; a group already gone needs no kill.
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil && !errors.Is(err, syscall.ESRCH) {
			return Result{}, fmt.Errorf("cannot kill the process group of %s: %w", argv[0], err)
		}
		<-done
		return Result{}, &Error{fmt.Sprintf("%s timed out after %s s", strings.Join(argv, " "), seconds(tool.Timeout))}
	}
	var exit *exec.ExitError
	if waitErr != nil && !errors.As(waitErr, &exit) {
		return Result{}, fmt.Errorf("cannot read the output of %s: %w", argv[0], waitErr)
	}
	status := cmd.ProcessState.Sys().(syscall.WaitStatus)
	code := status.ExitStatus()
	if status.Signaled() {
		code = -int(status.Signal())
	}
	return Result{Code: code, Stdout: decode(stdout.Bytes()), Stderr: decode(stderr.Bytes())}, nil
}

// osText is the operating system's text for why a command could not start, without the path Go puts before it.
func osText(err error) string {
	var errno syscall.Errno
	if errors.As(err, &errno) {
		return errno.Error()
	}
	return err.Error()
}

// seconds writes a timeout as Python wrote the number of seconds a source gave: 30 for whole seconds, 0.5 otherwise.
func seconds(timeout time.Duration) string {
	if timeout%time.Second == 0 {
		return strconv.FormatInt(int64(timeout/time.Second), 10)
	}
	return strconv.FormatFloat(timeout.Seconds(), 'f', -1, 64)
}
