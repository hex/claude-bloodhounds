// ABOUTME: Command line for claude-bloodhounds: parses the arguments and runs one command.
// ABOUTME: main hands the process's own arguments, environment and streams to run, which tests call in process.
package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"os/user"
	"strings"
	"time"

	"claude-bloodhounds/internal/brief"
	"claude-bloodhounds/internal/guard"
	"claude-bloodhounds/internal/schedule"
	"claude-bloodhounds/internal/status"
	"claude-bloodhounds/internal/store"
)

const usage = `usage: bloodhounds scan [--data-dir DIR]
       bloodhounds scan --scheduled --data-dir DIR --installed-as PATH [--plugin-id ID]
       bloodhounds status [--data-dir DIR]
       bloodhounds brief [--json] [--data-dir DIR]
       bloodhounds suppress FINGERPRINT --reason TEXT --days N [--data-dir DIR]
       bloodhounds schedule install --plugin-root DIR [--data-dir DIR]
       bloodhounds schedule status [--data-dir DIR]
       bloodhounds schedule uninstall [--data-dir DIR]
       bloodhounds data-dir [--data-dir DIR]
       bloodhounds guard`

func main() {
	os.Exit(run(os.Args[1:], environment(os.Environ()), os.Stdin, os.Stdout, os.Stderr))
}

// environment turns KEY=value entries into a map. As CPython's os.environ does (convertenviron in posixmodule.c),
// it skips an entry with no '=' and keeps the first entry for a key that appears twice.
func environment(entries []string) map[string]string {
	env := make(map[string]string, len(entries))
	for _, entry := range entries {
		key, value, found := strings.Cut(entry, "=")
		if _, seen := env[key]; found && !seen {
			env[key] = value
		}
	}
	return env
}

// run runs the command args names and returns the exit code: 2 for an unknown command or bad usage.
func run(args []string, env map[string]string, stdin io.Reader, stdout, stderr io.Writer) int {
	command := ""
	if len(args) > 0 {
		command = args[0]
	}
	switch command {
	case "guard":
		return guard.Hook(stdin, stdout, stderr)
	case "scan":
		return scanThisMac(args[1:], env, stdout, stderr)
	case "schedule":
		return scheduleCommand(args[1:], env, stdout, stderr)
	case "status":
		return statusCommand(args[1:], env, stdout, stderr, utcNow())
	case "brief":
		return briefCommand(args[1:], env, stdout, stderr, utcNow())
	case "suppress":
		return suppressCommand(args[1:], env, stdout, stderr, utcNow())
	case "data-dir":
		return dataDirCommand(args[1:], env, stdout, stderr)
	}
	fmt.Fprintln(stderr, usage)
	return 2
}

// utcNow is the moment a command runs, in UTC to the second, as every state file writes it.
func utcNow() time.Time {
	return time.Now().UTC().Truncate(time.Second)
}

// statusCommand prints the SessionStart note for the last scan at now, or nothing when there is nothing to say. It
// never scans.
func statusCommand(args []string, env map[string]string, stdout, stderr io.Writer, now time.Time) int {
	m, err := localSchedule(env)
	if err != nil {
		return failure(err, stderr)
	}
	return statusWithSchedule(args, env, stdout, stderr, now, m)
}

func statusWithSchedule(args []string, env map[string]string, stdout, stderr io.Writer, now time.Time, m schedule.Manager) int {
	args, option, ok := dataDirOption(args)
	if !ok || len(args) > 0 {
		return failure(&store.UsageError{Message: usage}, stderr)
	}
	dataDir, err := store.DataDir(env, option)
	if err != nil {
		return failure(err, stderr)
	}
	notice, err := m.Session(dataDir, env["CLAUDE_PLUGIN_ROOT"])
	if err != nil {
		if notice != "" {
			notice += "\n"
		}
		notice += "the daily scan's copy could not be refreshed: " + err.Error()
	}
	if err := status.PrintWithSchedule(dataDir, now, m.Home, notice, stdout); err != nil {
		return failure(err, stderr)
	}
	return 0
}

// briefCommand prints the brief of the last scan at now: Markdown, or with --json the JSON the pane reads. It never
// scans.
func briefCommand(args []string, env map[string]string, stdout, stderr io.Writer, now time.Time) int {
	args, option, ok := dataDirOption(args)
	if !ok || len(args) > 1 || (len(args) == 1 && args[0] != "--json") {
		return failure(&store.UsageError{Message: usage}, stderr)
	}
	dataDir, err := store.DataDir(env, option)
	if err != nil {
		return failure(err, stderr)
	}
	home, err := homeFolder(env)
	if err != nil {
		return failure(err, stderr)
	}
	if err := brief.Print(dataDir, len(args) == 1, now, home, stdout); err != nil {
		return failure(err, stderr)
	}
	return 0
}

// dataDirCommand prints the data folder the other commands use, after creating it and making it private, so a caller
// outside the program can read the same folder.
func dataDirCommand(args []string, env map[string]string, stdout, stderr io.Writer) int {
	args, option, ok := dataDirOption(args)
	if !ok || len(args) > 0 {
		return failure(&store.UsageError{Message: usage}, stderr)
	}
	dataDir, err := store.DataDir(env, option)
	if err != nil {
		return failure(err, stderr)
	}
	fmt.Fprintln(stdout, dataDir)
	return 0
}

// dataDirOption takes --data-dir DIR or --data-dir=DIR out of a command's arguments and returns the rest and DIR, or ""
// when the option is absent. Arguments after "--" are left alone. ok is false for an empty or missing value, a separate
// value that starts with "-", or a second --data-dir.
func dataDirOption(args []string) (rest []string, option string, ok bool) {
	given := false
	for i := 0; i < len(args); i++ {
		argument := args[i]
		if argument == "--" {
			rest = append(rest, args[i:]...)
			break
		}
		value, joined := strings.CutPrefix(argument, "--data-dir=")
		if argument == "--data-dir" {
			if i+1 >= len(args) || strings.HasPrefix(args[i+1], "-") {
				return nil, "", false
			}
			i++
			value, joined = args[i], true
		}
		if !joined {
			rest = append(rest, argument)
			continue
		}
		if given || value == "" {
			return nil, "", false
		}
		given, option = true, value
	}
	return rest, option, true
}

// failure writes a command's error to stderr and returns its exit code: 2 for bad usage or a refused data folder, 1 for
// a malformed state file, 3 for a scan refused because another holds the scan lock. Any other error, such as an OS
// error writing a file, exits 1 with the program's prefix, which the store's own errors already carry.
func failure(err error, stderr io.Writer) int {
	var usageErr *store.UsageError
	var dataErr *store.DataError
	var busyErr *store.ScanBusyError
	switch {
	case errors.As(err, &usageErr):
		fmt.Fprintln(stderr, usageErr)
		return 2
	case errors.As(err, &dataErr):
		fmt.Fprintln(stderr, dataErr)
		return 1
	case errors.As(err, &busyErr):
		fmt.Fprintln(stderr, busyErr)
		return 3
	}
	fmt.Fprintf(stderr, "bloodhounds: %v\n", err)
	return 1
}

// homeFolder is the home folder as Python's os.path.expanduser("~") finds it: HOME when it is set, even empty, else the
// user database's entry, without a trailing slash, or "/" when nothing is left.
func homeFolder(env map[string]string) (string, error) {
	home, set := env["HOME"]
	if !set {
		account, err := user.Current()
		if err != nil {
			return "", fmt.Errorf("cannot find the home folder: HOME is not set and the user database gave: %w", err)
		}
		home = account.HomeDir
	}
	if home = strings.TrimRight(home, "/"); home == "" {
		return "/", nil
	}
	return home, nil
}
