//go:build banner

// ABOUTME: Fails when a file under assets/ holds an address, a host or user name, a home path, an email or plan text.
// ABOUTME: Run: go test -tags banner ./assets/capture -run TestAssetsArePrivate. Prints file:line and the kind, never the match.

package capture

import (
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

var sgr = regexp.MustCompile("\x1b\\[[0-9;]*m")

// Addresses that may appear: the reserved example domains and the GitHub noreply form.
var allowedEmail = regexp.MustCompile(`(?i)@(example\.(com|org|net|test|invalid)|[a-z0-9.-]+\.example\.test|users\.noreply\.github\.com)$`)

var email = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)

type kind struct {
	name    string
	pattern *regexp.Regexp
}

var kinds = []kind{
	{"IPv4 address", regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)},
	{"IPv6 address", regexp.MustCompile(`(?i)\b(?:[0-9a-f]{1,4}:){3,7}[0-9a-f]{1,4}\b|\b[0-9a-f]{1,4}::[0-9a-f]{0,4}\b`)},
	{".local host name", regexp.MustCompile(`[A-Za-z0-9-]\.local\b`)},
	{"tailnet name", regexp.MustCompile(`\.ts\.net\b`)},
	{"home path", regexp.MustCompile(`/Users/|/home/[A-Za-z]|/var/folders/|/private/tmp/claude-\d+`)},
	{"plan or account text", regexp.MustCompile(`\bClaude (?:Max|Pro|Team|Ultra|Enterprise)\b|API Usage Billing|\bOrganization\b`)},
}

// personalWords are the names this machine and this user would leak: the parts of the user name, the home folder,
// the machine and the git email.
func personalWords(t *testing.T) []kind {
	words := map[string]bool{}
	u, err := user.Current()
	if err != nil {
		t.Fatalf("reading the current user: %v", err)
	}
	for _, part := range regexp.MustCompile(`[._-]`).Split(u.Username, -1) {
		words[part] = true
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Fatalf("reading the home folder: %v", err)
	}
	words[filepath.Base(home)] = true
	host, err := os.Hostname()
	if err != nil {
		t.Fatalf("reading the host name: %v", err)
	}
	words[strings.Split(host, ".")[0]] = true
	if out, err := exec.Command("git", "config", "--global", "user.email").Output(); err == nil {
		words[strings.TrimSpace(string(out))] = true
	}
	var out []kind
	for w := range words {
		if len(w) >= 3 {
			out = append(out, kind{"personal name", regexp.MustCompile(`(?i)(^|[^A-Za-z0-9])` + regexp.QuoteMeta(w) + `($|[^A-Za-z0-9])`)})
		}
	}
	return out
}

func TestAssetsArePrivate(t *testing.T) {
	root, err := exec.Command("git", "rev-parse", "--show-toplevel").Output()
	if err != nil {
		t.Fatalf("finding the checkout root: %v", err)
	}
	top := strings.TrimSpace(string(root))
	// What git would commit under assets/: tracked files and untracked ones it does not ignore.
	cmd := exec.Command("git", "ls-files", "--cached", "--others", "--exclude-standard", "assets")
	cmd.Dir = top
	listed, err := cmd.Output()
	if err != nil {
		t.Fatalf("listing assets/: %v", err)
	}
	all := append(append([]kind{}, kinds...), personalWords(t)...)
	checked := 0
	for _, name := range strings.Fields(string(listed)) {
		if strings.HasSuffix(name, ".png") || strings.HasSuffix(name, "privacy_test.go") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(top, name))
		if err != nil {
			t.Fatalf("reading %s: %v", name, err)
		}
		checked++
		for n, line := range strings.Split(sgr.ReplaceAllString(string(data), ""), "\n") {
			for _, k := range all {
				if k.pattern.MatchString(line) {
					t.Errorf("%s:%d: %s", name, n+1, k.name)
				}
			}
			for _, m := range email.FindAllString(line, -1) {
				if !allowedEmail.MatchString(m) {
					t.Errorf("%s:%d: email address", name, n+1)
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("no files under assets/ to check")
	}
	t.Logf("%d files checked", checked)
}
