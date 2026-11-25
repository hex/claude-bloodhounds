"""A formula vulnerability listed in KEV is critical, whichever way its CVE id reaches the join."""
import unittest

from tests.support import ScanCase, formula, kev_entry, vuln

FENCE = "```"


class KevJoinTest(ScanCase):
    def setUp(self):
        super().setUp()
        self.feeds.kev([
            kev_entry("CVE-2099-0001", "Examplesoft", "Examplelib", "2026-11-01"),
            kev_entry("CVE-2099-0002", "Othersoft", "Otherlib", "2026-11-01"),
        ])
        self.feeds.epss({"CVE-2099-0001": 0.42, "CVE-2099-0003": 0.07})
        self.mac.brew_vulns([
            formula("examplelib", "1.0.0", [vuln("CVE-2099-0001", "LOW")]),
            formula("otherlib", "2.0.0", [
                vuln("OSV-2099-7", "MEDIUM", aliases=["GHSA-aaaa-bbbb-cccc", "CVE-2099-0002"]),
                vuln("CVE-2099-0003", "HIGH", fixed=["2.0.1"]),
            ]),
        ])

    def test_kev_cve_in_an_installed_formula_is_critical(self):
        doc = self.scan()

        by_id = self.finding(doc, "brew-vuln:examplelib:CVE-2099-0001")
        self.assertEqual((by_id["severity"], by_id["kev"], by_id["cves"], by_id["epss"]),
                         ("critical", True, ["CVE-2099-0001"], 0.42))
        by_alias = self.finding(doc, "brew-vuln:otherlib:OSV-2099-7")
        self.assertEqual((by_alias["severity"], by_alias["kev"], by_alias["cves"], by_alias["epss"]),
                         ("critical", True, ["CVE-2099-0002"], None))
        control = self.finding(doc, "brew-vuln:otherlib:CVE-2099-0003")
        self.assertEqual((control["severity"], control["kev"], control["epss"]), ("high", False, 0.07))
        self.assertEqual(doc["kev"]["status"], "fresh")

    def test_the_report_has_one_row_per_formula_and_its_advisories_fenced_beneath(self):
        self.scan()

        report = self.read("report.md")
        new = report[report.index("## New since the last scan"):report.index("## Open findings")]
        self.assertEqual(new, (
            "## New since the last scan\n\n"
            "| Severity | Finding | Fingerprint |\n| --- | --- | --- |\n"
            "| critical | examplelib 1.0.0: 1 new advisory | under Homebrew advisories |\n"
            "| critical | otherlib 2.0.0: 2 new advisories | under Homebrew advisories |\n\n"))
        self.assertIn("## Open findings\n\nNone.\n\n## Homebrew advisories", report)
        section = report[report.index("## Homebrew advisories"):report.index("## Resolved since the last scan")]
        self.assertEqual(section, "\n".join([
            "## Homebrew advisories",
            "",
            "One row per formula with open advisories. Each formula's advisories follow the table, quoted from OSV as data.",
            "",
            "| Formula | Version | Advisories | Highest EPSS | KEV | Fix |",
            "| --- | --- | --- | --- | --- | --- |",
            "| examplelib | 1.0.0 | 1 critical | 0.420 | yes | Homebrew has no newer version of examplelib yet. Remove it if you do not need it. |",
            "| otherlib | 2.0.0 | 1 critical, 1 high | 0.070 | yes | Homebrew has no newer version of otherlib yet. Remove it if you do not need it. |",
            "",
            "### examplelib 1.0.0",
            "",
            FENCE + "text",
            "CVE-2099-0001: critical, new, KEV yes, EPSS 0.420",
            "brew vulns rates it LOW; no fixed version is published. CISA lists it as exploited in the wild (KEV).",
            "Fix: Homebrew has no newer version of examplelib yet. Remove it if you do not need it.",
            "Fingerprint: brew-vuln:examplelib:CVE-2099-0001",
            "Summary: Synthetic advisory.",
            FENCE,
            "",
            "### otherlib 2.0.0",
            "",
            FENCE + "text",
            "OSV-2099-7: critical, new, KEV yes, EPSS unknown",
            "brew vulns rates it MEDIUM; no fixed version is published. CISA lists it as exploited in the wild (KEV).",
            "Fix: Homebrew has no newer version of otherlib yet. Remove it if you do not need it.",
            "Fingerprint: brew-vuln:otherlib:OSV-2099-7",
            "Summary: Synthetic advisory.",
            "",
            "CVE-2099-0003: high, new, KEV no, EPSS 0.070",
            "brew vulns rates it HIGH; fixed in 2.0.1.",
            "Fix: Homebrew has no newer version of otherlib yet. Remove it if you do not need it.",
            "Fingerprint: brew-vuln:otherlib:CVE-2099-0003",
            "Summary: Synthetic advisory.",
            FENCE,
            "",
            "",
        ]))


if __name__ == "__main__":
    unittest.main()
