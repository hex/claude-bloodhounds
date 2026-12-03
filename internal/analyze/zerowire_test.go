// ABOUTME: Tests which apps and formulae a Zero Wire briefing's tags name: words of three letters or more that are
// ABOUTME: neither generic nor a kind of flaw, and ten matches at most. Values are worked from analyze.py's rules.
package analyze

import (
	"reflect"
	"testing"

	"claude-bloodhounds/internal/feeds"
)

func TestWhatAZeroWireBriefingsTagsName(t *testing.T) {
	snap := macWith(append([]string{"Go Tool", "com.example.gotool", "Example Server", "com.example.exampleserver"},
		sprockets()...), []string{"go"}, nil)
	cases := []struct {
		tags []string
		want []string
	}{
		// Go is two letters, too short to name the app or the formula.
		{[]string{"Go"}, nil},
		// Server is generic.
		{[]string{"Server"}, nil},
		{[]string{"Sprocket"}, []string{"app:Sprocket 1", "app:Sprocket 2", "app:Sprocket 3", "app:Sprocket 4",
			"app:Sprocket 5", "app:Sprocket 6", "app:Sprocket 7", "app:Sprocket 8", "app:Sprocket 9", "app:Sprocket 10"}},
	}
	for _, c := range cases {
		briefing := feeds.Briefing{Slug: "a-flaw", Title: "A flaw", CVEs: []string{}, Tags: c.tags, LastReviewed: "2026-11-19"}

		study := zeroWireStudy([]feeds.Briefing{briefing}, nil, snap, nil)

		var got []string
		if len(study) == 1 {
			got = study[0].MatchedOn
		} else if len(study) > 1 {
			t.Fatalf("tags %q: %d briefings, want at most 1", c.tags, len(study))
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("tags %q matched on %q, want %q", c.tags, got, c.want)
		}
	}
}
