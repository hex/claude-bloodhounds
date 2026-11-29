// ABOUTME: Tests the Zero Wire checks no scan test reaches: each refusal's exact text, the limits on slug, title, tag, CVE
// ABOUTME: and briefing counts, the whitespace a title and tag lose, a malformed cache, and the 20 hours a cache is used for.
package feeds

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// item is a valid Zero Wire feed item with slug a, its top-level and _zero_wire fields replaced by those given.
func item(top map[string]any, extra map[string]any) map[string]any {
	fields := map[string]any{"url": ZeroWirePage + "a", "title": "A title", "tags": []any{"Example"}}
	inner := map[string]any{"slug": "a", "cves": []any{"CVE-2099-0001"}, "last_reviewed": "2026-11-19"}
	maps.Copy(fields, top)
	maps.Copy(inner, extra)
	fields["_zero_wire"] = inner
	return fields
}

func feed(items ...any) map[string]any {
	return map[string]any{"items": items}
}

func repeated(text string, count int) []any {
	list := []any{}
	for range count {
		list = append(list, text)
	}
	return list
}

func TestEachMalformedZeroWireFeedIsRefusedWithItsReason(t *testing.T) {
	slug121 := strings.Repeat("a", 121)
	cases := []struct {
		doc  any
		want string
	}{
		{[]any{}, "the Zero Wire feed has no items list"},
		{map[string]any{"items": "none"}, "the Zero Wire feed has no items list"},
		{feed("an item"), "Zero Wire item 0 has no _zero_wire object"},
		{feed(map[string]any{"_zero_wire": []any{}}), "Zero Wire item 0 has no _zero_wire object"},
		{feed(item(map[string]any{"url": ZeroWirePage + slug121}, map[string]any{"slug": slug121})),
			"Zero Wire item 0 has an invalid slug"},
		{feed(item(nil, map[string]any{"slug": 7})), "Zero Wire item 0 has an invalid slug"},
		{feed(item(map[string]any{"url": nil}, nil)), "Zero Wire item 0 (a) has a url other than " + ZeroWirePage + "a"},
		{feed(item(map[string]any{"title": strings.Repeat("t", 201)}, nil)), "Zero Wire item 0 (a) has an invalid title"},
		{feed(item(map[string]any{"title": " \u00a0 "}, nil)), "Zero Wire item 0 (a) has an invalid title"},
		{feed(item(map[string]any{"title": nil}, nil)), "Zero Wire item 0 (a) has an invalid title"},
		{feed(item(nil, map[string]any{"cves": "CVE-2099-0001"})), "Zero Wire item 0 (a) has an invalid CVE id"},
		{feed(item(nil, map[string]any{"cves": append(repeated("CVE-2099-0001", 100), "CVE-99-1")})),
			"Zero Wire item 0 (a) has an invalid CVE id"},
		{feed(item(nil, nil), item(map[string]any{"url": "https://example.com/a"}, nil)), "Zero Wire item 1 (a) repeats a slug"},
		{feed(item(map[string]any{"tags": repeated("Example", 41)}, nil)), "Zero Wire item 0 (a) has an invalid tag list"},
		{feed(item(map[string]any{"tags": "Example"}, nil)), "Zero Wire item 0 (a) has an invalid tag list"},
		{feed(item(map[string]any{"tags": []any{strings.Repeat("t", 61)}}, nil)), "Zero Wire item 0 (a) has an invalid tag"},
		{feed(item(map[string]any{"tags": []any{""}}, nil)), "Zero Wire item 0 (a) has an invalid tag"},
		{feed(item(nil, map[string]any{"last_reviewed": "2026-02-29"})), "Zero Wire item 0 (a) has an invalid last_reviewed"},
		{feed(item(nil, map[string]any{"last_reviewed": "2026-11-19\n"})), "Zero Wire item 0 (a) has an invalid last_reviewed"},
		// Python's strptime read other scripts' digits in the year; Go reads ASCII digits only.
		{feed(item(nil, map[string]any{"last_reviewed": "\u0662\u0660\u0662\u0666-11-19"})),
			"Zero Wire item 0 (a) has an invalid last_reviewed"},
	}
	for _, c := range cases {
		_, err := parseZeroWire(c.doc)

		var refusal *feedError
		if !errors.As(err, &refusal) || err.Error() != c.want {
			t.Errorf("parseZeroWire(%v) = %v, want a *feedError %q", c.doc, err, c.want)
		}
	}
}

func TestAZeroWireBriefingAtEachLimitIsKeptStripped(t *testing.T) {
	slug120, title200, tag60 := strings.Repeat("a", 120), strings.Repeat("t", 200), strings.Repeat("g", 60)
	doc := feed(item(map[string]any{"url": ZeroWirePage + slug120, "title": "\u00a0" + title200 + " ",
		"tags": append(repeated("Example", 39), " "+tag60+"\u2003")},
		map[string]any{"slug": slug120, "cves": repeated("CVE-2099-0001", 100)}))

	briefings, err := parseZeroWire(doc)

	tags := append(texts(repeated("Example", 39)), tag60)
	want := []Briefing{{Slug: slug120, Title: title200, CVEs: texts(repeated("CVE-2099-0001", 100)), Tags: tags,
		LastReviewed: "2026-11-19"}}
	if err != nil || !reflect.DeepEqual(briefings, want) {
		t.Errorf("parseZeroWire = %v, %v; want %v", briefings, err, want)
	}
}

func TestAZeroWireFeedOf200BriefingsIsKept(t *testing.T) {
	var items []any
	for n := range 200 {
		slug := fmt.Sprintf("item-%d", n)
		items = append(items, item(map[string]any{"url": ZeroWirePage + slug}, map[string]any{"slug": slug}))
	}

	briefings, err := parseZeroWire(feed(items...))

	if err != nil || len(briefings) != 200 || briefings[199].Slug != "item-199" {
		t.Errorf("parseZeroWire of 200 items = %d briefings, %v; want 200, the last item-199", len(briefings), err)
	}
}

func TestAZeroWireCacheIsUsedUntilItIs20HoursOld(t *testing.T) {
	cases := []struct {
		age       time.Duration
		requests  int
		fetchedAt string
		slug      string
	}{
		{20*time.Hour - time.Second, 0, "2026-11-19T13:00:01Z", "cached"},
		{20 * time.Hour, 1, "2026-11-20T09:00:00Z", "fetched"},
	}
	for _, c := range cases {
		data := t.TempDir()
		cache := map[string]any{"fetched_at": formatTime(scanTime.Add(-c.age)), "briefings": []any{map[string]any{
			"slug": "cached", "title": "Cached", "cves": []any{}, "tags": []any{}, "last_reviewed": "2026-11-18"}}}
		text, err := json.Marshal(cache)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(data, "zero_wire.json"), text, 0o600); err != nil {
			t.Fatal(err)
		}
		answer, err := json.Marshal(feed(item(map[string]any{"url": ZeroWirePage + "fetched"}, map[string]any{"slug": "fetched"})))
		if err != nil {
			t.Fatal(err)
		}
		requests := 0

		zeroWire, err := RefreshZeroWire(data, scanTime, Endpoints{ZeroWire: "https://feeds.example/zero-wire",
			Client: answering(200, string(answer), &requests)})

		if err != nil || zeroWire.State() != Fresh || requests != c.requests || *zeroWire.FetchedAt() != c.fetchedAt ||
			len(zeroWire.Briefings) != 1 || zeroWire.Briefings[0].Slug != c.slug {
			t.Errorf("a cache %v old: RefreshZeroWire = %v, %v, %v with %d requests; want fresh, fetched at %s, briefing %s, "+
				"with %d", c.age, zeroWire.Status, zeroWire.Briefings, err, requests, c.fetchedAt, c.slug, c.requests)
		}
	}
}

// texts are the items of list, each a string.
func texts(list []any) []string {
	texts := []string{}
	for _, value := range list {
		texts = append(texts, value.(string))
	}
	return texts
}

func TestAZeroWireCacheThatIsNotABriefingListIsMalformed(t *testing.T) {
	cases := []struct {
		fields map[string]any
		want   string
	}{
		{map[string]any{}, "it has no briefings list"},
		{map[string]any{"briefings": "none"}, "it has no briefings list"},
		{map[string]any{"briefings": []any{"a briefing"}}, "it has no briefings list"},
		{map[string]any{"briefings": []any{}}, "the Zero Wire feed has no briefings"},
		{map[string]any{"briefings": []any{map[string]any{"slug": 7}}}, "Zero Wire item 0 has an invalid slug"},
	}
	for _, c := range cases {
		_, err := zeroWireCache(c.fields)

		var refusal *feedError
		if !errors.As(err, &refusal) || err.Error() != c.want {
			t.Errorf("zeroWireCache(%v) = %v, want a *feedError %q", c.fields, err, c.want)
		}
	}
}
