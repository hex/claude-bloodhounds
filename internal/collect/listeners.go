// ABOUTME: Reads the TCP ports processes listen on from lsof, and whether each process is Apple's, by the executable
// ABOUTME: path the kernel reports for its pid rather than the name or argv[0] it chose.
package collect

import (
	"cmp"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"claude-bloodhounds/internal/pyvalue"
	"claude-bloodhounds/internal/snapshot"
)

// applePrefixes are the folders only Apple's software lives in. A listener is Apple's when every process behind it runs
// an executable inside one of them.
var applePrefixes = []string{"/System/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/bin/", "/sbin/", "/Library/Apple/"}

// unsafeNameCharacters are the characters a process name loses, each to "_", before the report quotes it.
var unsafeNameCharacters = regexp.MustCompile(`[^A-Za-z0-9 ._+@()-]`)

// safeName is a process name with every character outside A-Z a-z 0-9 space . _ + @ ( ) - made "_", cut to 64.
func safeName(text string) string {
	safe := unsafeNameCharacters.ReplaceAllString(text, "_")
	// Every character left is ASCII, so 64 bytes are 64 characters.
	return safe[:min(len(safe), 64)]
}

// addressScope says who can reach an address lsof prints: any network, this Mac only, or one interface.
func addressScope(address string) string {
	switch {
	case address == "*" || address == "0.0.0.0" || address == "[::]":
		return "any"
	case strings.HasPrefix(address, "127.") || address == "[::1]" || address == "localhost" ||
		strings.HasPrefix(address, "[::ffff:127."):
		return "loopback"
	}
	return "specific"
}

type listenerKey struct {
	port    snapshot.Port
	address string
	process string
}

// collectListeners reads every TCP port in the LISTEN state, one row per port, address and process name, with the pids
// behind it. lsof exits 1 with no output at all when nothing listens; output on either stream with that exit means it
// failed. A pid line whose pid is not a number stops the scan, as it stopped the Python's; an address line whose port is
// not decimal digits is passed over, and a port of any size is read whole, as Python's int() reads it.
func collectListeners(sources Sources, errs *errorList) ([]snapshot.Listener, error) {
	const collector = "listeners"
	result, ok, err := command(sources.Lsof, collector, errs)
	if !ok || err != nil {
		return nil, err
	}
	if result.Code != 0 && !(result.Code == 1 && pyvalue.Strip(result.Stdout) == "" && pyvalue.Strip(result.Stderr) == "") {
		errs.add(collector, fmt.Sprintf("lsof exited %d: %s", result.Code, tail(errOrOut(result.Stderr, result.Stdout), tailLimit)))
		return nil, nil
	}
	rows := map[listenerKey][]int32{}
	var pid int32
	havePid, haveProcess := false, false
	process := ""
	for _, line := range splitLines(result.Stdout) {
		_, size := utf8.DecodeRuneInString(line)
		field, value := line[:size], line[size:]
		switch field {
		case "p":
			number, err := strconv.ParseInt(value, 10, 32)
			if err != nil {
				return nil, fmt.Errorf("lsof printed the pid line %q, which holds no pid: %w", line, err)
			}
			pid, havePid, haveProcess = int32(number), true, false
		case "c":
			process, haveProcess = safeName(value), true
		case "n":
			if !havePid || !haveProcess {
				continue
			}
			colon := strings.LastIndex(value, ":")
			address, port := "", value
			if colon >= 0 {
				address, port = value[:colon], value[colon+1:]
			}
			number, err := snapshot.ParsePort(port)
			if err != nil {
				// collect.py passes over an address whose port is not digits.
				continue
			}
			key := listenerKey{number, address, process}
			if !slices.Contains(rows[key], pid) {
				rows[key] = append(rows[key], pid)
			}
		}
	}
	paths := map[int32]string{}
	for _, pids := range rows {
		for _, pid := range pids {
			if path, read := executablePath(pid); read {
				paths[pid] = path
			}
		}
	}
	keys := slices.SortedFunc(maps.Keys(rows), func(a, b listenerKey) int {
		return cmp.Or(a.port.Compare(b.port), cmp.Compare(a.address, b.address), cmp.Compare(a.process, b.process))
	})
	listeners := []snapshot.Listener{}
	for _, key := range keys {
		listeners = append(listeners, snapshot.Listener{Port: key.port, Address: key.address, Scope: addressScope(key.address),
			Process: key.process, Apple: appleOrigin(rows[key], paths)})
	}
	return listeners, nil
}

// appleOrigin is whether every pid runs an executable in Apple's folders, or nil when any pid's executable could not be
// read: it had exited, or the kernel would not say.
func appleOrigin(pids []int32, paths map[int32]string) *bool {
	apple := true
	for _, pid := range pids {
		path, read := paths[pid]
		if !read {
			return nil
		}
		if !slices.ContainsFunc(applePrefixes, func(prefix string) bool { return strings.HasPrefix(path, prefix) }) {
			apple = false
		}
	}
	return &apple
}
