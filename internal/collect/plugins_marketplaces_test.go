// ABOUTME: Tests which marketplaces count as official, a reserved name from Anthropic's GitHub organization and nothing
// ABOUTME: like it, and how each marketplace's source is shown, with credentials and queries in a URL never kept.
package collect

import (
	"fmt"
	"strings"
	"testing"
)

func TestOnlyAReservedNameFromAnthropicsOnGitHubIsOfficial(t *testing.T) {
	h := newPluginHome(t)
	cases := []struct {
		market, source string
		official       bool
		shown          string
	}{
		{"claude-plugins-official", `{"source": "github", "repo": "anthropics/claude-plugins-official"}`, true,
			"github anthropics/claude-plugins-official"},
		{"anthropic-agent-skills", `{"source": "github", "repo": "ANTHROPICS/skills"}`, true, "github ANTHROPICS/skills"},
		{"claude-plugins-community", `{"source": "github", "repo": "anthropics/claude-plugins-community"}`, false,
			"github anthropics/claude-plugins-community"},
		{"anthropic-marketplace", `{"source": "github", "repo": "example/anthropic-marketplace"}`, false,
			"github example/anthropic-marketplace"},
		{"claude-for-financial-services", `{"source": "github", "repo": "anthropics-example/plugins"}`, false,
			"github anthropics-example/plugins"},
		{"claude-code-plugins", `{"source": "git", "url": "https://github.com/Anthropics/claude-code.git"}`, true,
			"git github.com/Anthropics/claude-code.git"},
		{"agent-skills", `{"source": "git", "url": "https://github.com.example.net/anthropics/skills.git"}`, false,
			"git github.com.example.net/anthropics/skills.git"},
		{"anthropic-plugins", `{"source": "git", "url": "https://githubb.com/anthropics/plugins.git"}`, false,
			"git githubb.com/anthropics/plugins.git"},
		{"life-sciences", `{"source": "git", "url": "https://user:secret-token@github.com/anthropics/life-sciences.git?token=abc#main"}`,
			false, "git github.com/anthropics/life-sciences.git"},
		{"knowledge-work-plugins", `{"source": "git", "url": "git@github.com:anthropics/knowledge-work-plugins.git"}`, false,
			"git github.com:anthropics/knowledge-work-plugins.git"},
		{"financial-services-plugins", `{"source": "git", "url": "http://github.com/anthropics/financial-services-plugins.git"}`,
			false, "git github.com/anthropics/financial-services-plugins.git"},
		{"first-party-plugins", fmt.Sprintf(`{"source": "directory", "path": %q}`, h.path("dev/first-party")), false,
			"directory ~/dev/first-party"},
		{"claude-for-legal", `{"source": "url", "url": "https://example.com/legal/marketplace.json"}`, false,
			"url example.com/legal/marketplace.json"},
		{"example-npm-market", `{"source": "npm", "package": "example-market"}`, false, "unreadable source"},
		{"claude-code-marketplace", `{"source": "github", "repo": "example/claude-code-marketplace"}`, false,
			"github example/claude-code-marketplace"},
	}
	var known, installs []string
	for _, c := range cases {
		known = append(known, fmt.Sprintf(`%q: {"source": %s, "installLocation": %q}`, c.market, c.source,
			h.path(".claude/plugins/marketplaces/"+c.market)))
	}
	h.file(".claude/plugins/known_marketplaces.json", "{"+strings.Join(known, ", ")+"}")
	// A marketplace added from claude.ai, and one also in known_marketplaces.json, which wins.
	h.file(".claude/plugins/known_marketplaces_claudeai.json", fmt.Sprintf(`{
  "claude-tag-plugins": {"source": {"source": "github", "repo": "anthropics/claude-tag-plugins"}, "installLocation": %q},
  "claude-code-marketplace": {"source": {"source": "github", "repo": "anthropics/claude-code"}, "installLocation": %q}
}`, h.path(".claude/plugins/marketplaces/claude-tag-plugins"), h.path(".claude/plugins/marketplaces/claude-code-marketplace")))
	cases = append(cases, struct {
		market, source string
		official       bool
		shown          string
	}{"claude-tag-plugins", "", true, "github anthropics/claude-tag-plugins"},
		struct {
			market, source string
			official       bool
			shown          string
		}{"gone-market", "", false, "missing"})
	for _, c := range cases {
		installs = append(installs, fmt.Sprintf(`"example@%s": [{"scope": "user", "installPath": %q}]`, c.market,
			h.path(".claude/plugins/cache/"+c.market+"/example/1.0.0")))
	}
	h.file(".claude/plugins/installed_plugins.json", `{"version": 2, "plugins": {`+strings.Join(installs, ", ")+`}}`)

	plugins := byID(t, h.inventory())

	for _, c := range cases {
		plugin := plugins["example@"+c.market]
		if plugin.Official != c.official || plugin.MarketplaceSource != c.shown {
			t.Errorf("example@%s: official %v, source %q; want official %v, source %q", c.market, plugin.Official,
				plugin.MarketplaceSource, c.official, c.shown)
		}
	}
}

func TestASourceThatIsNotAnAnthropicsRepositoryOnGitHubIsNotOfficial(t *testing.T) {
	cases := []struct{ source, shown string }{
		{`{"source": "github", "repo": "anthropics/../example/market"}`, "unreadable source"},
		{`{"source": "github", "repo": "anthropics/./market"}`, "unreadable source"},
		{`{"source": "github", "repo": "anthropics"}`, "unreadable source"},
		{`{"source": "github", "repo": "anthropics/"}`, "unreadable source"},
		{`{"source": "github", "repo": "anthropics/.."}`, "github anthropics/.."},
		{`{"source": "github", "repo": "https://user:s3cret@github.com/anthropics/market"}`, "unreadable source"},
		{`{"source": "github", "repo": "anthropics/claude-plugins-official@main"}`, "unreadable source"},
		{`{"source": "github", "repo": "anthropics/claude-plugins-official#main"}`, "unreadable source"},
		{`{"source": "github", "repo": "anthropics/claude plugins"}`, "unreadable source"},
		{`{"source": "github", "repo": "anthrop.ics/claude-plugins-official"}`, "unreadable source"},
		{`{"source": "git", "url": "https://github.com/anthropics/"}`, "git github.com/anthropics/"},
		{`{"source": "git", "url": "https://github.com/anthropics/.."}`, "git github.com/anthropics/.."},
		{`{"source": "url", "url": "https://github.com/anthropics/claude-plugins-official"}`,
			"url github.com/anthropics/claude-plugins-official"},
		{`{"source": "git", "url": "https://github.com/anthropics/../example/market.git"}`,
			"git github.com/anthropics/../example/market.git"},
		{`{"source": "git", "url": "https://github.com/anthropics/market/extra.git"}`, "git github.com/anthropics/market/extra.git"},
	}
	for _, c := range cases {
		h := newPluginHome(t)
		h.file(".claude/plugins/known_marketplaces.json", fmt.Sprintf(`{"claude-plugins-official": {"source": %s,
			"installLocation": %q}}`, c.source, h.path("market")))
		h.file(".claude/plugins/installed_plugins.json", fmt.Sprintf(`{"version": 2, "plugins": {
			"example@claude-plugins-official": [{"scope": "user", "installPath": %q}]}}`, h.path("cache/example")))

		plugin := byID(t, h.inventory())["example@claude-plugins-official"]

		if plugin.Official || plugin.MarketplaceSource != c.shown {
			t.Errorf("source %s: official %v, shown %q; want not official, shown %q", c.source, plugin.Official,
				plugin.MarketplaceSource, c.shown)
		}
	}
}

func TestEveryReservedNameFromAnthropicsOnGitHubIsOfficial(t *testing.T) {
	names := []string{"claude-code-marketplace", "claude-code-plugins", "claude-plugins-official", "anthropic-marketplace",
		"anthropic-plugins", "agent-skills", "anthropic-agent-skills", "life-sciences", "knowledge-work-plugins",
		"claude-for-legal", "claude-for-financial-services", "financial-services-plugins", "first-party-plugins",
		"claude-tag-plugins"}
	sources := map[string]string{
		"github":            `{"source": "github", "repo": "anthropics/%s"}`,
		"git, host in caps": `{"source": "git", "url": "https://GitHub.COM/anthropics/%s.git"}`,
	}
	for kind, source := range sources {
		h := newPluginHome(t)
		var known, installs []string
		for _, name := range names {
			known = append(known, fmt.Sprintf(`%q: {"source": %s, "installLocation": %q}`, name, fmt.Sprintf(source, name),
				h.path(".claude/plugins/marketplaces/"+name)))
			installs = append(installs, fmt.Sprintf(`"example@%s": [{"scope": "user", "installPath": %q}]`, name,
				h.path(".claude/plugins/cache/"+name)))
		}
		h.file(".claude/plugins/known_marketplaces.json", "{"+strings.Join(known, ", ")+"}")
		h.file(".claude/plugins/installed_plugins.json", `{"version": 2, "plugins": {`+strings.Join(installs, ", ")+`}}`)

		plugins := byID(t, h.inventory())

		for _, name := range names {
			if !plugins["example@"+name].Official {
				t.Errorf("%s from %s is not official, want official", name, kind)
			}
		}
	}
}
