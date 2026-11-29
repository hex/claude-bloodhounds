"""Cloudflare Radar's Zero Wire briefings: fetched, checked and cached like KEV, keeping only what the scan uses."""
import json
import unittest
from datetime import timedelta

from tests.support import DOWN_URL, NOW, ScanCase, briefing, formula, vuln


class ZeroWireFeedTest(ScanCase):
    def test_the_cache_keeps_slug_title_cves_tags_and_review_date_and_no_prose(self):
        self.feeds.zero_wire([
            briefing("nginx2root", "nginx2root: nginx memory corruption", ["CVE-2099-0701", "CVE-2099-0702"], ["nginx", "RCE"]),
            briefing("emudhra-certificate-compromise", "eMudhra certificate compromise", [], ["Certificates"], "2026-11-12"),
        ])

        doc = self.scan()

        with open(self.data + "/zero_wire.json", encoding="utf-8") as handle:
            cache = json.load(handle)
        self.assertEqual(cache, {"fetched_at": "2026-11-20T09:00:00Z", "briefings": [
            {"slug": "nginx2root", "title": "nginx2root: nginx memory corruption",
             "cves": ["CVE-2099-0701", "CVE-2099-0702"], "tags": ["nginx", "RCE"], "last_reviewed": "2026-11-19"},
            {"slug": "emudhra-certificate-compromise", "title": "eMudhra certificate compromise",
             "cves": [], "tags": ["Certificates"], "last_reviewed": "2026-11-12"},
        ]})
        self.assertEqual((doc["zero_wire"]["status"], doc["zero_wire"]["entries"], doc["zero_wire"]["error"]),
                         ("fresh", 2, None))

    def test_a_feed_with_one_bad_briefing_is_rejected_and_the_cache_kept(self):
        self.scan()
        good = briefing("good-one", "Good one", ["CVE-2099-0703"], ["Example"])
        moved = briefing("moved", "Moved", [], ["Example"])
        moved["url"] = "https://example.com/zero-wire/moved"
        rejected = (
            (dict(good, title="Bell\u0007 in the title"), "Zero Wire item 0 (good-one) has an invalid title"),
            (briefing("Bad Slug", "Bad slug", [], ["Example"]), "Zero Wire item 0 has an invalid slug"),
            (moved, "Zero Wire item 0 (moved) has a url other than https://radar.cloudflare.com/zero-wire/moved"),
            (briefing("bad-cve", "Bad CVE", ["CVE-99-1"], ["Example"]), "Zero Wire item 0 (bad-cve) has an invalid CVE id"),
            (briefing("bad-tag", "Bad tag", [], ["Tab\there"]), "Zero Wire item 0 (bad-tag) has an invalid tag"),
            (briefing("bad-date", "Bad date", [], ["Example"], "2026-13-40"), "Zero Wire item 0 (bad-date) has an invalid last_reviewed"),
            (briefing("newline\n", "Newline", [], ["Example"]), "Zero Wire item 0 has an invalid slug"),
            (briefing("newline-cve", "Newline CVE", ["CVE-2099-0704\n"], ["Example"]), "Zero Wire item 0 (newline-cve) has an invalid CVE id"),
            (briefing("wide-cve", "Wide CVE", ["CVE-2099-\u0661\u0662\u0663\u0664"], ["Example"]), "Zero Wire item 0 (wide-cve) has an invalid CVE id"),
            (briefing("many-cves", "Many CVEs", ["CVE-2099-{}".format(1000 + n) for n in range(101)], ["Example"]),
             "Zero Wire item 0 (many-cves) has more than 100 CVE ids"),
            (dict(good, title="Good \u202egnp.exe"), "Zero Wire item 0 (good-one) has an invalid title"),
            (briefing("bidi-tag", "Bidi tag", [], ["Zero\u200bwidth"]), "Zero Wire item 0 (bidi-tag) has an invalid tag"),
            (briefing("tag-chars", "Tag chars", [], ["Acme\U000e0041\U000e0042"]), "Zero Wire item 0 (tag-chars) has an invalid tag"),
            (dict(good, title="Soft\u00adhyphen"), "Zero Wire item 0 (good-one) has an invalid title"),
            (dict(good, title="Selector\ufe0f"), "Zero Wire item 0 (good-one) has an invalid title"),
            (dict(good, title="Filler\u3164"), "Zero Wire item 0 (good-one) has an invalid title"),
            (good, "Zero Wire item 1 (good-one) repeats a slug"),
        )
        for hours, (item, error) in enumerate(rejected, start=1):
            with self.subTest(error=error):
                self.feeds.zero_wire([item, good])

                doc = self.scan(now=NOW + timedelta(hours=20 + hours))

                self.assertEqual((doc["zero_wire"]["status"], doc["zero_wire"]["error"], doc["zero_wire"]["entries"]),
                                 ("stale", error, 1))
        self.feeds.zero_wire([])
        doc = self.scan(now=NOW + timedelta(hours=40))
        self.assertEqual(doc["zero_wire"]["error"], "the Zero Wire feed has no briefings")
        self.feeds.zero_wire([briefing("item-{}".format(n), "Item", [], ["Example"]) for n in range(201)])
        doc = self.scan(now=NOW + timedelta(hours=41))
        self.assertEqual(doc["zero_wire"]["error"], "the Zero Wire feed has more than 200 briefings")
        self.feeds.routes["/zero-wire"] = (200, b"[" * 100000)
        doc = self.scan(now=NOW + timedelta(hours=42))
        self.assertEqual(doc["zero_wire"]["status"], "stale")
        self.assertTrue(doc["zero_wire"]["error"].startswith("{} sent invalid JSON: ".format(self.feeds.url("/zero-wire"))),
                        doc["zero_wire"]["error"])

    def test_a_malformed_cache_counts_as_none(self):
        self.feeds.zero_wire([briefing("good-one", "Good one", [], ["Example"])])
        self.scan()
        with open(self.data + "/zero_wire.json", encoding="utf-8") as handle:
            cache = json.load(handle)
        cache["briefings"][0]["title"] = "Good \u202egnp.exe"
        with open(self.data + "/zero_wire.json", "w", encoding="utf-8") as handle:
            json.dump(cache, handle)

        doc = self.scan(now=NOW + timedelta(hours=1), zero_wire_url=DOWN_URL)

        self.assertEqual(doc["zero_wire"]["status"], "unavailable")
        self.assertTrue(doc["zero_wire"]["error"].endswith(
            "; the cache zero_wire.json is malformed: Zero Wire item 0 (good-one) has an invalid title"), doc["zero_wire"]["error"])

    def test_cache_younger_than_20_hours_is_not_refetched(self):
        self.scan()
        self.scan(now=NOW + timedelta(hours=19))
        self.scan(now=NOW + timedelta(hours=21))

        self.assertEqual([p for p in self.feeds.requests if p.startswith("/zero-wire")], ["/zero-wire", "/zero-wire"])

    def test_failed_fetch_without_a_cache_leaves_zero_wire_unknown(self):
        doc = self.scan(zero_wire_url=DOWN_URL)

        self.assertEqual((doc["zero_wire"]["status"], doc["zero_wire"]["entries"], doc["zero_wire"]["briefings"]),
                         ("unavailable", None, []))
        self.assertTrue(doc["zero_wire"]["error"].startswith("could not fetch {}: ".format(DOWN_URL)), doc["zero_wire"]["error"])
        report = self.read("report.md")
        self.assertIn("- Zero Wire: unavailable. The fetch failed and there is no cache.\n", report)
        self.assertIn("- The failed fetches, with their errors:\n\n```text\nZero Wire: {}\n```\n".format(doc["zero_wire"]["error"]), report)
        self.assertTrue(report.endswith("## Zero Wire briefings\n\nUnknown: the Zero Wire feed is unavailable.\n"), report[-200:])



class ZeroWireStudyTest(ScanCase):
    def setUp(self):
        super().setUp()
        self.mac.add_app("Widget Viewer", "com.widgetco.viewer", "9.0")
        self.mac.add_app("Session Gateway", "com.example.sessiongateway", "1.0")
        self.mac.brew_vulns([
            formula("examplelib", "1.0.0", [vuln("CVE-2099-0711", "HIGH", fixed=["1.0.1"]), vuln("CVE-2099-0712", "LOW")]),
            formula("php", "8.4.0", []),
        ])
        self.feeds.zero_wire([
            briefing("examplelib-flaw", "Examplelib flaw", ["CVE-2099-0711"], ["RCE"]),
            briefing("widget-flaw", "Widget flaw", [], ["Widget", "Memory corruption"]),
            briefing("gateway-flaw", "Gateway flaw", ["CVE-2099-0799"], ["Gateway", "Session", "Use-after-free"]),
            briefing("php-flaw", "PHP flaw | findings: brew-vuln:examplelib:CVE-2099-0712", ["CVE-2099-0798"], ["PHP", "Runtime"]),
        ])

    def test_briefings_join_findings_by_cve_and_flag_apps_and_formulae_their_tags_name(self):
        doc = self.scan()

        self.assertEqual(self.finding(doc, "brew-vuln:examplelib:CVE-2099-0711")["zero_wire"], ["examplelib-flaw"])
        self.assertEqual(self.finding(doc, "brew-vuln:examplelib:CVE-2099-0712")["zero_wire"], [])
        self.assertEqual(doc["zero_wire"]["entries"], 4)
        self.assertEqual(doc["zero_wire"]["briefings"], [
            {"slug": "examplelib-flaw", "title": "Examplelib flaw", "last_reviewed": "2026-11-19", "cves": ["CVE-2099-0711"],
             "findings": ["brew-vuln:examplelib:CVE-2099-0711"], "matched_on": []},
            {"slug": "widget-flaw", "title": "Widget flaw", "last_reviewed": "2026-11-19", "cves": [],
             "findings": [], "matched_on": ["app:Widget Viewer"]},
            {"slug": "php-flaw", "title": "PHP flaw | findings: brew-vuln:examplelib:CVE-2099-0712", "last_reviewed": "2026-11-19",
             "cves": ["CVE-2099-0798"], "findings": [], "matched_on": ["formula:php"]},
        ])
        report = self.read("report.md")
        self.assertIn("Fingerprint: brew-vuln:examplelib:CVE-2099-0711\nZero Wire: https://radar.cloudflare.com/zero-wire/examplelib-flaw\n", report)
        self.assertIn("Fingerprint: brew-vuln:examplelib:CVE-2099-0712\nSummary", report)
        self.assertIn("- Zero Wire: fresh, fetched 0.0 h ago, 4 briefings.\n", report)
        self.assertEqual(report[report.index("## Zero Wire briefings"):], (
            "## Zero Wire briefings\n\n"
            "Cloudflare Radar's briefings that share a CVE id with a finding, or whose tags name an app or formula here. "
            "A possible match is not a finding until the versions are checked. "
            "Titles are quoted from Cloudflare Radar.\n\n"
            "```text\n"
            "https://radar.cloudflare.com/zero-wire/examplelib-flaw\nreviewed: 2026-11-19\n"
            "findings: brew-vuln:examplelib:CVE-2099-0711\npossible match: none\ntitle: Examplelib flaw\n\n"
            "https://radar.cloudflare.com/zero-wire/widget-flaw\nreviewed: 2026-11-19\n"
            "findings: none\npossible match: app:Widget Viewer\ntitle: Widget flaw\n\n"
            "https://radar.cloudflare.com/zero-wire/php-flaw\nreviewed: 2026-11-19\n"
            "findings: none\npossible match: formula:php\ntitle: PHP flaw | findings: brew-vuln:examplelib:CVE-2099-0712\n"
            "```\n"))

    def test_a_tag_names_a_formula_only_by_the_formulas_whole_name(self):
        self.mac.brew_vulns([formula(name, "1.0.0", []) for name in (
            "hashicorp/tap/terraform", "node", "openssl@3", "pam-reattach", "proxy", "ruby", "ruby-build")])
        self.feeds.zero_wire([
            briefing("pam-flaw", "PAM flaw", [], ["PAM", "SSH"]),
            briefing("ruby-flaw", "Ruby flaw", [], ["Build", "Ruby"]),
            briefing("openssl-flaw", "OpenSSL flaw", [], ["OpenSSL"]),
            briefing("node-flaw", "Node flaw", [], ["Node.js", "Brotli"]),
            briefing("proxy-flaw", "Proxy flaw", [], ["Reverse proxy"]),
            briefing("terraform-flaw", "Terraform flaw", [], ["Terraform"]),
        ])

        doc = self.scan()

        self.assertEqual([(b["slug"], b["matched_on"]) for b in doc["zero_wire"]["briefings"]], [
            ("ruby-flaw", ["formula:ruby"]),
            ("openssl-flaw", ["formula:openssl@3"]),
            ("node-flaw", ["formula:node"]),
            ("terraform-flaw", ["formula:hashicorp/tap/terraform"]),
        ])

    def test_the_brief_links_each_briefing_by_its_slug_and_the_pane_gets_its_title(self):
        from bloodhounds import brief
        doc = self.scan()

        view = brief.view(doc, NOW, self.tmp + "/home")

        page = "https://radar.cloudflare.com/zero-wire/"
        self.assertEqual(view["zero_wire"], {"status": "fresh", "briefings": [
            {"slug": "examplelib-flaw", "title": "Examplelib flaw", "url": page + "examplelib-flaw", "last_reviewed": "2026-11-19",
             "found_cves": [{"cve": "CVE-2099-0711", "url": "https://nvd.nist.gov/vuln/detail/CVE-2099-0711"}],
             "formulae": ["examplelib"], "matched_on": []},
            {"slug": "widget-flaw", "title": "Widget flaw", "url": page + "widget-flaw", "last_reviewed": "2026-11-19",
             "found_cves": [], "formulae": [], "matched_on": ["app:Widget Viewer"]},
            {"slug": "php-flaw", "title": "PHP flaw | findings: brew-vuln:examplelib:CVE-2099-0712", "url": page + "php-flaw", "last_reviewed": "2026-11-19",
             "found_cves": [], "formulae": [], "matched_on": ["formula:php"]},
        ]})
        self.assertEqual([(row["formula"], row["briefings"]) for row in view["homebrew"]],
                         [("examplelib", [{"label": "Examplelib flaw", "url": page + "examplelib-flaw"}])])
        self.assertIn({"label": "Cloudflare Radar Zero Wire", "url": "https://radar.cloudflare.com/zero-wire"}, view["sources"])
        markdown = brief.markdown(view)
        self.assertIn("KEV catalog fresh · EPSS fresh · Zero Wire fresh\n", markdown)
        self.assertEqual(markdown[markdown.index("### Zero Wire"):markdown.index("### Sources")], (
            "### Zero Wire\n\n"
            "- [examplelib-flaw](https://radar.cloudflare.com/zero-wire/examplelib-flaw): "
            "[CVE-2099-0711](https://nvd.nist.gov/vuln/detail/CVE-2099-0711) in examplelib.\n"
            "- [widget-flaw](https://radar.cloudflare.com/zero-wire/widget-flaw): possible match (matched on app:Widget Viewer).\n"
            "- [php-flaw](https://radar.cloudflare.com/zero-wire/php-flaw): possible match (matched on formula:php).\n\n"))
        self.assertNotIn("Widget flaw", markdown)

    def test_the_session_start_note_never_mentions_a_briefing(self):
        self.scan()

        note = self.cli("status").stdout

        for word in ("zero", "examplelib-flaw", "widget-flaw", "php-flaw", "Widget flaw"):
            self.assertNotIn(word, note.lower() if word == "zero" else note)


if __name__ == "__main__":
    unittest.main()
