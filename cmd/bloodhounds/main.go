// ABOUTME: Command line for claude-bloodhounds: parses the arguments and runs one command.
// ABOUTME: main hands the process's own arguments, environment and streams to run, which tests call in process.
package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"claude-bloodhounds/internal/guard"
)

const usage = `usage: bloodhounds scan
       bloodhounds status
       bloodhounds brief [--json]
       bloodhounds suppress FINGERPRINT --reason TEXT --days N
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
	}
	fmt.Fprintln(stderr, usage)
	return 2
}
