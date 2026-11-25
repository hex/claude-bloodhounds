"""A formula vulnerability listed in KEV is critical, whichever way its CVE id reaches the join."""
import unittest

from tests.support import ScanCase, formula, kev_entry, vuln


class KevJoinTest(ScanCase):
    def test_kev_cve_in_an_installed_formula_is_critical(self):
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


if __name__ == "__main__":
    unittest.main()
