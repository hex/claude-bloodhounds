// ABOUTME: Studies the Zero Wire briefings that concern this Mac: those sharing a CVE id with a finding, which gains the
// ABOUTME: briefing's slug, and those whose tags name an app or formula here, a possible match.
package analyze

import (
	"slices"
	"strings"

	"claude-bloodhounds/internal/feeds"
	"claude-bloodhounds/internal/snapshot"
)

// tagWordLength is the fewest letters a tag word needs to name something on this Mac (PHP, SSH).
const tagWordLength = 3

// flawWords name a kind of flaw or a role rather than a product, so a tag word among them names nothing on this Mac.
var flawWords = map[string]bool{
	"memory": true, "corruption": true, "injection": true, "sql": true, "rce": true, "remote": true, "code": true,
	"execution": true, "command": true, "bypass": true, "authentication": true, "privilege": true, "escalation": true,
	"deserialization": true, "use": true, "after": true, "free": true, "race": true, "condition": true, "overflow": true,
	"denial": true, "dos": true, "xss": true, "csrf": true, "ssrf": true, "traversal": true, "path": true,
	"compression": true, "session": true, "cache": true, "gateway": true, "appliance": true, "proxy": true,
	"reverse": true, "vpn": true, "api": true, "rest": true, "cms": true, "kernel": true, "certificate": true,
	"certificates": true, "zero": true, "day": true,
}

// tagWords are the words of the tags long enough and specific enough to name something on this Mac.
func tagWords(tags ...string) map[string]bool {
	set := map[string]bool{}
	for _, tag := range tags {
		for word := range words(tag) {
			if len(word) >= tagWordLength && !genericWords[word] && !flawWords[word] {
				set[word] = true
			}
		}
	}
	return set
}

// isSubset reports whether every word of a is in b.
func isSubset(a, b map[string]bool) bool {
	for word := range a {
		if !b[word] {
			return false
		}
	}
	return true
}

// tagsName reports whether a briefing's tags name this app or formula. An app needs one tag word among the words of its
// names. A formula needs one tag that holds every word of its name without its tap and @version, and one tag word among
// them, so Terraform names hashicorp/tap/terraform and PAM does not name pam-reattach.
func tagsName(tags []string, item haystackItem) bool {
	formula, isFormula := strings.CutPrefix(item.label, "formula:")
	if !isFormula {
		return shareAWord(tagWords(tags...), item.words)
	}
	name := formula[strings.LastIndex(formula, "/")+1:]
	name, _, _ = strings.Cut(name, "@")
	nameWords := words(name)
	for _, tag := range tags {
		if isSubset(nameWords, words(tag)) && shareAWord(nameWords, tagWords(tag)) {
			return true
		}
	}
	return false
}

// zeroWireStudy returns the briefings that concern this Mac, in the feed's order: those sharing a CVE id with a finding,
// whose slug the finding gains, and those whose tags name an app or formula here, at most matchesPerEntry of them.
func zeroWireStudy(briefings []feeds.Briefing, found []Finding, snap snapshot.Snapshot) []Briefing {
	study := []Briefing{}
	if briefings == nil {
		return study
	}
	haystack := matchHaystack(snap)
	for _, briefing := range briefings {
		joined := []string{}
		for i := range found {
			if shareACVE(found[i].CVEs, briefing.CVEs) {
				found[i].ZeroWire = append(found[i].ZeroWire, briefing.Slug)
				joined = append(joined, found[i].Fingerprint)
			}
		}
		hits := []string{}
		for _, item := range haystack {
			if len(hits) < matchesPerEntry && tagsName(briefing.Tags, item) {
				hits = append(hits, item.label)
			}
		}
		if len(joined) > 0 || len(hits) > 0 {
			study = append(study, Briefing{Slug: briefing.Slug, Title: briefing.Title, LastReviewed: briefing.LastReviewed,
				CVEs: briefing.CVEs, Findings: joined, MatchedOn: hits})
		}
	}
	return study
}

func shareACVE(a, b []string) bool {
	for _, cve := range a {
		if slices.Contains(b, cve) {
			return true
		}
	}
	return false
}
