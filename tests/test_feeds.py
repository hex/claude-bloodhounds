"""KEV and EPSS outages: a cached catalog is used and its age shown; with no cache, KEV is unknown."""
import json
import unittest
from datetime import timedelta

from tests.support import DOWN_URL, NOW, ScanCase, formula, kev_entry, vuln


class KevOutageTest(ScanCase):
    def setUp(self):
        super().setUp()
        self.feeds.kev([kev_entry("CVE-2099-0301", "Examplesoft", "Examplelib", "2026-11-01")])
        self.mac.brew_vulns([formula("examplelib", "1.0.0", [vuln("CVE-2099-0301", "LOW")])])

    def test_failed_fetch_uses_the_cache_and_reports_its_age(self):
        self.scan()

        doc = self.scan(now=NOW + timedelta(hours=30), kev_url=DOWN_URL)

        self.assertEqual((doc["kev"]["status"], doc["kev"]["age_hours"], doc["kev"]["fetched_at"]),
                         ("stale", 30.0, "2026-11-20T09:00:00Z"))
        self.assertEqual(self.finding(doc, "brew-vuln:examplelib:CVE-2099-0301")["severity"], "critical")
        report = self.read("report.md")
        self.assertIn("- KEV catalog: stale. The fetch failed; using the cache from 30.0 h ago.\n", report)
        self.assertIn("- The failed fetches, with their errors:\n\n```text\nKEV catalog: {}\n```\n".format(doc["kev"]["error"]), report)
        self.assertTrue(doc["kev"]["error"].startswith("could not fetch {}: ".format(DOWN_URL)), doc["kev"]["error"])

    def test_a_catalog_with_an_impossible_date_or_no_entries_is_rejected_and_the_cache_kept(self):
        self.scan()
        rejected = (
            ([kev_entry("CVE-2099-0302", "Examplesoft", "Examplelib", "9999-99-99")],
             "KEV entry 0 (CVE-2099-0302) has an invalid dateAdded"),
            ([], "the KEV catalog has no entries"),
            ([kev_entry("CVE-2099-0303", "Example\nsoft", "Examplelib", "2026-11-01")],
             "every KEV entry holds a control or invisible character"),
        )
        for hours, (entries, error) in zip((30, 60, 90), rejected):
            with self.subTest(error=error):
                self.feeds.kev(entries)

                doc = self.scan(now=NOW + timedelta(hours=hours))

                self.assertEqual((doc["kev"]["status"], doc["kev"]["error"], doc["kev"]["entries"]), ("stale", error, 1))
                self.assertEqual(self.finding(doc, "brew-vuln:examplelib:CVE-2099-0301")["severity"], "critical")

    def test_an_entry_whose_text_hides_characters_is_left_out_and_named(self):
        # A line break, a control, a direction mark, an unassigned, private-use or surrogate code point, a line or
        # paragraph separator, a variation selector, a Hangul filler and the other characters that draw nothing.
        hidden = ["Example\nsoft", "Bell\u0007", "Example\u061clib", "Un\u0378assigned", "Private\ue000", "Half\ud800",
                  "Line\u2028", "Para\u2029", "Selector\ufe00", "Selector\U000e0100", "Selector\U000e01ef",
                  "Filler\u115f", "Filler\u1160", "Filler\u3164", "Filler\uffa0", "Joiner\u034f", "Khmer\u17b4",
                  "Khmer\u17b5", "Braille\u2800", "Object\ufffc", "Wide\u3000space"]
        left_out = ["CVE-2099-{}".format(1000 + n) for n in range(len(hidden))]
        self.feeds.kev([kev_entry("CVE-2099-0301", "Examplesoft", "Examplelib", "2026-11-01")]
                       + [kev_entry(cve, "Examplesoft", text, "2026-11-01") for cve, text in zip(left_out, hidden)])
        self.mac.brew_vulns([formula("examplelib", "1.0.0", [vuln("CVE-2099-0301", "LOW"), vuln("CVE-2099-1000", "LOW")])])

        fetched = self.scan()
        cached = self.scan(now=NOW + timedelta(hours=1))

        for doc in (fetched, cached):
            self.assertEqual((doc["kev"]["status"], doc["kev"]["entries"], doc["kev"]["left_out"]), ("fresh", 1, left_out))
            self.assertEqual(self.finding(doc, "brew-vuln:examplelib:CVE-2099-0301")["severity"], "critical")
            left = self.finding(doc, "brew-vuln:examplelib:CVE-2099-1000")
            self.assertEqual((left["severity"], left["kev"]), ("critical", True))
            self.assertIn("- The KEV catalog had 21 entries whose vendor, product or name holds a control or invisible "
                          "character. The scan left them out: {} and 1 more.\n".format(", ".join(left_out[:20])),
                          self.read("report.md"))

    def test_cache_younger_than_20_hours_is_not_refetched(self):
        self.scan()
        self.scan(now=NOW + timedelta(hours=19))
        self.scan(now=NOW + timedelta(hours=21))

        self.assertEqual([p for p in self.feeds.requests if p.startswith("/kev")], ["/kev", "/kev"])

    def test_failed_fetch_without_a_cache_leaves_kev_unknown(self):
        doc = self.scan(kev_url=DOWN_URL)

        self.assertEqual((doc["kev"]["status"], doc["kev"]["entries"]), ("unavailable", None))
        vuln_finding = self.finding(doc, "brew-vuln:examplelib:CVE-2099-0301")
        self.assertEqual((vuln_finding["severity"], vuln_finding["kev"]), ("low", False))
        self.assertEqual(self.finding(doc, "coverage:kev-unavailable")["severity"], "info")
        report = self.read("report.md")
        self.assertIn("KEV status is unknown: no finding below can be marked as exploited in the wild.", report)
        self.assertIn("## New in KEV\n\nUnknown: the KEV catalog is unavailable.", report)

    def test_a_malformed_cache_counts_as_none(self):
        self.feeds.epss({"CVE-2099-0301": 0.25})
        self.scan()
        with open(self.data + "/kev.json", encoding="utf-8") as handle:
            kev = json.load(handle)
        spoiled = (
            ("kev.json", json.dumps(dict(kev, entries=kev["entries"] + [dict(kev["entries"][0], cveID="CVE-2099-0399",
                                                                                vendorProject="Example\nsoft")])),
             "it holds an entry with a control or invisible character"),
            ("kev.json", json.dumps(dict(kev, entries=None)), "the KEV catalog has no vulnerabilities list"),
            ("kev.json", json.dumps(dict(kev, left_out=["CVE-99-1"])), "it has an invalid left_out list"),
            ("kev.json", json.dumps(dict(kev, fetched_at="yesterday")), "it has an invalid fetched_at"),
            ("kev.json", "{", "it is not valid JSON"),
            ("kev.json", "[" * 100000, "it is not valid JSON"),
            ("kev.json", json.dumps(dict(kev, fetched_at="2099-01-01T00:00:00Z")), "it has a fetched_at after the scan"),
            ("epss.json", json.dumps({"fetched_at": "2026-11-20T09:00:00Z", "scores": {"CVE-2099-0301": 7}}),
             "an EPSS row has an epss that is not a number from 0 to 1"),
        )
        for hours, (name, text, why) in enumerate(spoiled, start=1):
            with self.subTest(why=why):
                with open(self.data + "/" + name, "w", encoding="utf-8") as handle:
                    handle.write(text)
                feed = "kev" if name == "kev.json" else "epss"

                doc = self.scan(now=NOW + timedelta(hours=hours), **{feed + "_url": DOWN_URL})

                self.assertEqual(doc[feed]["status"], "unavailable")
                self.assertTrue(doc[feed]["error"].startswith("could not fetch {}".format(DOWN_URL)), doc[feed]["error"])
                self.assertTrue(doc[feed]["error"].endswith("; the cache {} is malformed: {}".format(name, why)), doc[feed]["error"])

        doc = self.scan(now=NOW + timedelta(hours=10))

        self.assertEqual((doc["kev"]["status"], doc["kev"]["fetched_at"]), ("fresh", "2026-11-20T17:00:00Z"))
        self.assertEqual(self.finding(doc, "brew-vuln:examplelib:CVE-2099-0301")["severity"], "critical")

    def test_epss_scores_that_are_not_numbers_from_0_to_1_fall_back_to_the_cache(self):
        for bad in (True, 10 ** 400, "NaN", 1.5):
            with self.subTest(epss=repr(bad)[:12]):
                self.feeds.epss({"CVE-2099-0301": 0.25})
                self.scan()
                body = {"status": "OK", "data": [{"cve": "CVE-2099-0301", "epss": bad, "percentile": "0.5"}]}
                self.feeds.routes["/epss"] = (200, json.dumps(body).encode())

                doc = self.scan(now=NOW + timedelta(hours=1))

                self.assertEqual((doc["epss"]["status"], doc["epss"]["fetched_at"], doc["epss"]["error"]),
                                 ("stale", "2026-11-20T09:00:00Z", "an EPSS row has an epss that is not a number from 0 to 1"))
                self.assertEqual(self.finding(doc, "brew-vuln:examplelib:CVE-2099-0301")["epss"], 0.25)

    def test_failed_epss_fetch_leaves_scores_unknown(self):
        doc = self.scan(epss_url=DOWN_URL)

        self.assertEqual(doc["epss"]["status"], "unavailable")
        self.assertIsNone(self.finding(doc, "brew-vuln:examplelib:CVE-2099-0301")["epss"])
        report = self.read("report.md")
        self.assertIn("- EPSS: unavailable. The fetch failed; every EPSS score is unknown.\n", report)
        self.assertIn("```text\nEPSS: could not fetch {}".format(DOWN_URL), report)


class KevStudyTest(ScanCase):
    def test_new_entries_since_the_last_scan_with_possible_matches(self):
        self.mac.add_app("Widget Viewer", "com.widgetco.viewer", "9.0")
        self.feeds.kev([
            kev_entry("CVE-2099-0401", "WidgetCo", "Widget Viewer", "2026-11-19"),
            kev_entry("CVE-2099-0402", "Nobody", "Nothing Here", "2026-11-14"),
            kev_entry("CVE-2099-0403", "Examplelib Project", "examplelib", "2026-11-01"),
        ])
        first = self.scan()

        self.assertEqual([(e["cveID"], e["possible_match"], e["matched_on"]) for e in first["new_kev"]], [
            ("CVE-2099-0401", True, ["app:Widget Viewer"]),
            ("CVE-2099-0402", False, []),
        ])
        self.assertEqual(first["findings"], [])
        report = self.read("report.md")
        self.assertIn("```text\n"
                      "CVE-2099-0401\nadded: 2026-11-19\npossible match: app:Widget Viewer\nvendor: WidgetCo\nproduct: Widget Viewer\n\n"
                      "CVE-2099-0402\nadded: 2026-11-14\npossible match: none\nvendor: Nobody\nproduct: Nothing Here\n"
                      "```\n", report)

        self.feeds.kev([
            kev_entry("CVE-2099-0401", "WidgetCo", "Widget Viewer", "2026-11-19"),
            kev_entry("CVE-2099-0404", "Othersoft", "examplelib", "2026-11-19"),
            kev_entry("CVE-2099-0405", "Othersoft", "Other", "2026-11-21"),
        ])
        second = self.scan(now=NOW + timedelta(days=1))

        self.assertEqual([(e["cveID"], e["matched_on"]) for e in second["new_kev"]],
                         [("CVE-2099-0405", []), ("CVE-2099-0404", ["formula:examplelib"])])
        third = self.scan(now=NOW + timedelta(days=2))
        self.assertEqual(third["new_kev"], [])

    def test_a_possible_match_needs_a_distinctive_whole_word_and_an_apple_entry_software_for_this_mac(self):
        self.mac.respond("brew", "list --formula --versions", out="bats-core 1.11.0\nexamplelib 1.0.0\n")
        self.mac.add_app("Widget Viewer", "com.widgetco.viewer", "9.0")
        self.mac.add_app("Pages", "com.apple.iWork.Pages", "14.0")
        self.mac.add_app("Numbers Helper", "com.example.numbers", "1.0")
        apple_software = "macOS, Safari, WebKit or Xcode (compare with this Mac's macOS version, its apps and pending updates)"
        self.feeds.kev([
            kev_entry("CVE-2099-0421", "Drupal", "Core", "2026-11-19"),
            kev_entry("CVE-2099-0422", "WidgetCo", "Viewer Server", "2026-11-19"),
            kev_entry("CVE-2099-0423", "Apple", "Multiple Products", "2026-11-19"),
            kev_entry("CVE-2099-0424", "Exa", "Web App", "2026-11-19"),
            kev_entry("CVE-2099-0425", "Examplelibs", "Tools", "2026-11-19"),
            kev_entry("CVE-2099-0426", "Apple", "iOS and iPadOS", "2026-11-19"),
            kev_entry("CVE-2099-0427", "Apple", "iOS, iPadOS, and watchOS", "2026-11-19"),
            kev_entry("CVE-2099-0428", "Apple", "Safari", "2026-11-19"),
            kev_entry("CVE-2099-0429", "Apple", "Pages", "2026-11-19"),
            kev_entry("CVE-2099-0430", "Apple", "Numbers", "2026-11-19"),
            kev_entry("CVE-2099-0431", "Apple", "OS X", "2026-11-19"),
            kev_entry("CVE-2099-0432", "Apple", "iOS, iPadOS, and macOS", "2026-11-19"),
        ])

        doc = self.scan()

        self.assertEqual([(e["cveID"], e["possible_match"], e["matched_on"]) for e in doc["new_kev"]], [
            ("CVE-2099-0432", True, [apple_software]),
            ("CVE-2099-0431", True, [apple_software]),
            ("CVE-2099-0430", False, []),
            ("CVE-2099-0429", True, ["app:Pages"]),
            ("CVE-2099-0428", True, [apple_software]),
            ("CVE-2099-0427", False, []),
            ("CVE-2099-0426", False, []),
            ("CVE-2099-0425", False, []),
            ("CVE-2099-0424", False, []),
            ("CVE-2099-0423", True, [apple_software]),
            ("CVE-2099-0422", True, ["app:Widget Viewer"]),
            ("CVE-2099-0421", False, []),
        ])

    def test_an_entry_dated_after_today_does_not_hide_the_entries_added_before_it(self):
        self.feeds.kev([
            kev_entry("CVE-2099-0411", "Nobody", "Nothing Here", "2026-11-19"),
            kev_entry("CVE-2099-0412", "Nobody", "Nothing Here", "2026-12-25"),
        ])
        first = self.scan()
        self.assertEqual([e["cveID"] for e in first["new_kev"]], ["CVE-2099-0412", "CVE-2099-0411"])

        self.feeds.kev([
            kev_entry("CVE-2099-0411", "Nobody", "Nothing Here", "2026-11-19"),
            kev_entry("CVE-2099-0412", "Nobody", "Nothing Here", "2026-12-25"),
            kev_entry("CVE-2099-0413", "Nobody", "Nothing Here", "2026-11-21"),
        ])
        second = self.scan(now=NOW + timedelta(days=1))
        third = self.scan(now=NOW + timedelta(days=2))

        self.assertEqual([e["cveID"] for e in second["new_kev"]], ["CVE-2099-0413"])
        self.assertEqual(third["new_kev"], [])


if __name__ == "__main__":
    unittest.main()
