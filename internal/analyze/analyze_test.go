// ABOUTME: Tests analysis rules on their own, with cases the scan tests do not drive: how far a Homebrew upgrade goes for an
// ABOUTME: advisory, the fix each finding offers, and feed ages rounded as Python's round does. Expected values come from the spec.
package analyze

import (
	"testing"
	"time"

	"claude-bloodhounds/internal/snapshot"
)

// The cases of tests/test_collectors.py's test_the_fix_offers_an_upgrade_only_when_homebrew_has_a_newer_version: upgrading
// examplelib from 1.0.0 to 1.0.3.
func TestAnUpgradeReachesFallsShortOfOrLeavesUnverifiedAnAdvisorysFix(t *testing.T) {
	cases := []struct {
		fixed []string
		want  string
	}{
		{[]string{"1.0.1"}, "reaches-fix"},
		{[]string{"2.0.0"}, "short-of-fix"},
		{[]string{"0123456789abcdef0123456789abcdef01234567"}, "fix-unverified"},
		{[]string{"0.9.5", "1.0.5"}, "short-of-fix"},
		{[]string{"1.0.2", "1.1.5"}, "fix-unverified"},
		{[]string{}, "fix-unverified"},
		{[]string{"v1.0.3_1", "1.0.3.0"}, "reaches-fix"},
		{[]string{"18446744073709551617.0"}, "short-of-fix"},
	}
	for _, c := range cases {
		if got := upgradeReach("1.0.0", "1.0.3", c.fixed); got != c.want {
			t.Errorf("upgradeReach(1.0.0, 1.0.3, %q) = %s, want %s", c.fixed, got, c.want)
		}
	}
}

func TestTheFixOffersAnUpgradeOnlyWhenHomebrewHasANewerVersion(t *testing.T) {
	outdated := []snapshot.Outdated{
		{Name: "examplelib", Installed: "1.0.0", Current: "1.0.3"},
		{Name: "example/tap/otherlib", Installed: "2.0.0", Current: "2.0.5"},
		{Name: "pinnedlib", Installed: "3.0.0", Current: "3.0.4", Pinned: true},
		{Name: "caskthing", Installed: "1.0", Current: "2.0", Cask: true},
	}
	text := func(s *string) string {
		if s == nil {
			return "nil"
		}
		return *s
	}
	cases := []struct {
		outdated  []snapshot.Outdated
		name      string
		checkedAt string
		fix       string
		upgradeTo string
		upgrade   string
	}{
		{outdated, "examplelib", "installed", "brew upgrade examplelib (1.0.0 to 1.0.3): fixed by the upgrade", "1.0.3", "reaches-fix"},
		{outdated, "examplelib", "current", "brew upgrade examplelib (1.0.0 to 1.0.3): not fixed by the upgrade", "1.0.3", "short-of-fix"},
		{outdated, "pinnedlib", "installed", "pinnedlib is pinned at 3.0.0, so brew upgrade leaves it; Homebrew has 3.0.4. " +
			"Run `brew unpin pinnedlib` yourself if you mean to upgrade it.", "nil", "nil"},
		{outdated, "otherlib", "installed", "Homebrew has no newer version of otherlib yet. Remove it if you do not need it.", "nil", "nil"},
		{outdated, "caskthing", "installed", "Homebrew has no newer version of caskthing yet. Remove it if you do not need it.", "nil", "nil"},
		{[]snapshot.Outdated{}, "examplelib", "not rechecked", "Carried from an earlier scan; examplelib is not outdated now, so " +
			"recheck this advisory once brew vulns checks examplelib again.", "nil", "nil"},
		{nil, "examplelib", "installed", "Homebrew's list of outdated formulae could not be read: run `brew outdated examplelib` " +
			"to see whether it has a newer version.", "nil", "nil"},
	}
	for _, c := range cases {
		fix, upgradeTo, upgrade := upgradeAdvice(c.outdated, c.name, "1.0.0", []string{"1.0.1"}, c.checkedAt)
		if fix != c.fix || text(upgradeTo) != c.upgradeTo || text(upgrade) != c.upgrade {
			t.Errorf("upgradeAdvice(%s, %s) = %q, %s, %s; want %q, %s, %s", c.name, c.checkedAt, fix, text(upgradeTo),
				text(upgrade), c.fix, c.upgradeTo, c.upgrade)
		}
	}
}

func TestAFeedsAgeIsRoundedToOneDecimalOnTheFloatsBinaryValue(t *testing.T) {
	now := time.Date(2026, 11, 20, 9, 0, 0, 0, time.UTC)
	cases := []struct {
		before time.Duration
		want   float64
	}{
		{540 * time.Second, 0.1},  // 0.15 h is just below 0.15 in binary
		{900 * time.Second, 0.2},  // 0.25 h is a tie, which rounds to even
		{1260 * time.Second, 0.3}, // 0.35 h is just below 0.35 in binary
		{20 * time.Hour, 20.0},
	}
	for _, c := range cases {
		stamp := now.Add(-c.before).Format(snapshot.TimeFormat)
		if got := hoursSince(now, &stamp); got == nil || *got != c.want {
			t.Errorf("hoursSince(%s before) = %v, want %v", c.before, got, c.want)
		}
	}
	if got := hoursSince(now, nil); got != nil {
		t.Errorf("hoursSince(nil) = %v, want nil", *got)
	}
}
