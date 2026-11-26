"""A collector that fails never reads as clean; Homebrew's absence and brew vulns' exit codes are handled."""
import json
import os
import plistlib
import time
import unittest
from datetime import timedelta

from tests.support import NOW, ScanCase, formula, vuln

PENDING = ("Software Update Tool\n\nFinding available software\nSoftware Update found the following new or updated software:\n"
           "* Label: macOS 27.0.1-26A200\n\tTitle: macOS 27.0.1, Version: 27.0.1, Size: 1000KiB, Recommended: YES, Action: restart, \n")


class CollectorFailureTest(ScanCase):
    def snapshot(self):
        return json.loads(self.read("snapshot.json"))

    def test_failed_firewall_check_reads_unknown_and_rates_like_off(self):
        self.mac.respond_fixed("firewall", err="socketfilterfw: permission denied", code=1)
        self.mac.respond("launchctl", "print system/com.openssh.sshd", out="system/com.openssh.sshd = {\n}\n")

        doc = self.scan()

        self.assertEqual(self.snapshot()["posture"]["firewall"], "unknown")
        self.assertEqual(self.snapshot()["errors"], [
            {"collector": "posture.firewall", "message": "firewall exited 1: socketfilterfw: permission denied"}])
        self.assertIn("| Firewall | unknown |", self.read("report.md"))
        self.assertEqual(self.finding(doc, "coverage:collector:posture.firewall")["severity"], "info")
        self.assertEqual(self.finding(doc, "sharing:remote_login")["severity"], "high")
        self.assertNotIn("posture:firewall:off", self.fingerprints(doc))

    def test_timed_out_update_check_reads_unknown(self):
        self.mac.sources["softwareupdate"]["timeout"] = 1
        self.mac.respond_fixed("softwareupdate", err="No new software available.\n", sleep=30)

        started = time.monotonic()
        self.scan()
        elapsed = time.monotonic() - started

        snapshot = self.snapshot()
        self.assertIsNone(snapshot["pending_updates"])
        self.assertEqual([e["collector"] for e in snapshot["errors"]], ["pending_updates"])
        self.assertTrue(snapshot["errors"][0]["message"].endswith("--list timed out after 1 s"), snapshot["errors"][0])
        self.assertIn("| Pending Apple updates | unknown |", self.read("report.md"))
        self.assertLess(elapsed, 15)

    def test_lsof_error_reads_unknown_and_no_listeners_reads_empty(self):
        self.mac.respond_fixed("lsof", err="lsof: illegal option character: -\nlsof 4.91\n", code=1)

        self.scan()

        self.assertIsNone(self.snapshot()["listeners"])
        self.assertEqual(self.snapshot()["errors"], [
            {"collector": "listeners", "message": "lsof exited 1: lsof: illegal option character: -\nlsof 4.91"}])
        self.assertIn("| Listening on any network | unknown |", self.read("report.md"))

        self.mac.respond_fixed("lsof", code=1)
        self.scan(now=NOW + timedelta(hours=1))

        self.assertEqual((self.snapshot()["listeners"], self.snapshot()["errors"]), ([], []))

    def test_an_unreadable_app_bundle_is_an_error_and_the_other_apps_are_read(self):
        self.mac.add_bundle("Broken Markup", b"<?xml version='1.0'?><plist><dict><key>CFBundleIdentifier</key>")
        self.mac.add_bundle("Listed", plistlib.dumps(["com.example.listed"]))
        self.mac.add_app("Zeta Tool", "com.example.zeta", "1.2")

        self.scan()

        self.assertEqual([(a["name"], a["bundle_id"], a["version"]) for a in self.snapshot()["apps"]],
                         [("Example Editor", "com.example.editor", "3.1.0"), ("Zeta Tool", "com.example.zeta", "1.2")])
        self.assertEqual(self.snapshot()["errors"], [
            {"collector": "apps", "message": "unreadable Info.plist in: Broken Markup.app, Listed.app"}])

    def test_collected_text_that_hides_characters_is_skipped_with_an_error(self):
        self.mac.add_app("Widget\nvendor: Microsoft", "com.example.widget", "1.0")
        self.mac.add_app("Bidi App", "com.example.\u202ebidi", "1.0")
        self.mac.add_app("Tagged", "com.example.tagged", "1.0\U000e0041")
        self.mac.add_app("Util\u202e\nvendor: Microsoft/Plain", "com.example.plain", "1.0")
        self.mac.add_bundle("Bad\nkev: yes \u202e", b"not a plist")
        self.mac.add_app("Zeta Tool", "com.example.zeta", "1.2")
        self.mac.respond_fixed("softwareupdate", out=PENDING.replace("Title: macOS", "Title: \u202emacOS"))
        self.mac.respond_fixed("systemextensionsctl", out=(
            "2 extension(s)\n"
            "--- com.apple.system_extension.network_extension\n"
            "enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n"
            "*\t*\tEXAMPLE123\tcom.example.filter (1.0/1)\tExample Network Filter\t[activated enabled]\n"
            "*\t*\tEXAMPLE456\tcom.example.other (1.0/1)\tExample\u202e Filter\t[activated enabled]\n"))
        self.mac.brew_vulns([], complete=False, skipped=["evil/tap/x\u202e\nCVE-2099-0999"],
                            unscanned={"plainlib": "no\u200bdata", "bad\u202elib": "untrusted_tap"},
                            outdated_without_sbom=["y\U000e0041"])

        self.scan()

        snapshot = self.snapshot()
        self.assertEqual([(a["name"], a["bundle_id"], a["version"]) for a in snapshot["apps"]],
                         [("Example Editor", "com.example.editor", "3.1.0"), ("Zeta Tool", "com.example.zeta", "1.2")])
        self.assertIsNone(snapshot["pending_updates"])
        self.assertEqual(snapshot["management"]["system_extensions"], ["Example Network Filter"])
        vulns = snapshot["brew"]["vulns"]
        self.assertEqual((vulns["skipped"], vulns["unscanned"], vulns["outdated_without_sbom"]), ([], {"plainlib": "unknown"}, []))
        self.assertCountEqual(snapshot["errors"], [
            {"collector": "pending_updates", "message":
                "softwareupdate listed an update whose label, title or version holds a control or invisible character"},
            {"collector": "management.system_extensions", "message":
                "skipped 1 system extension whose name holds a control or invisible character"},
            {"collector": "apps", "message":
                "skipped 5 apps whose folder name, bundle id or version holds a control or invisible character"},
            {"collector": "brew.vulns", "message": "skipped a package name with characters outside A-Z a-z 0-9 @ . _ + / -"},
            {"collector": "brew.vulns", "message": "skipped a package name with characters outside A-Z a-z 0-9 @ . _ + / -"},
            {"collector": "brew.vulns", "message": "skipped a package name with characters outside A-Z a-z 0-9 @ . _ + / -"},
            {"collector": "brew.vulns", "message":
                "read the reason brew vulns gave for plainlib as unknown: it holds a control or invisible character"},
        ])

    def test_an_advisory_summary_that_hides_characters_is_dropped_with_an_error(self):
        forged = "Real summary.\n\nCVE-2099-0999: critical, new, KEV yes, EPSS 0.990"
        self.mac.brew_vulns([formula("examplelib", "1.0.0", [vuln("CVE-2099-0901", "HIGH", summary=forged, fixed=["1.0.1"]),
                                                             vuln("CVE-2099-0902", "LOW", summary="  Plain summary.  ")])])

        doc = self.scan()

        self.assertIsNone(self.finding(doc, "brew-vuln:examplelib:CVE-2099-0901")["advisory"])
        self.assertEqual(self.finding(doc, "brew-vuln:examplelib:CVE-2099-0902")["advisory"], "Plain summary.")
        self.assertIn({"collector": "brew.vulns", "message":
                       "dropped the summary of CVE-2099-0901: it holds a control or invisible character"}, self.snapshot()["errors"])
        self.assertNotIn("CVE-2099-0999", self.read("report.md"))

    def test_findings_of_a_section_that_failed_are_carried_not_resolved(self):
        self.mac.respond_fixed("softwareupdate", out=PENDING)
        first = self.scan()
        self.assertEqual(self.finding(first, "os-update:macOS 27.0.1")["severity"], "high")

        self.mac.respond_fixed("softwareupdate", err="Cannot reach the update server.\n", code=1)
        second = self.scan(now=NOW + timedelta(days=1))

        carried = self.finding(second, "os-update:macOS 27.0.1")
        self.assertEqual((carried["status"], carried["carried_from"]), ("unchanged", "2026-11-20T09:00:00Z"))
        self.assertEqual(second["resolved"], [])


class PostureTest(ScanCase):
    def snapshot(self):
        return json.loads(self.read("snapshot.json"))

    def test_gatekeeper_off_reads_off_although_spctl_exits_1(self):
        self.mac.respond_fixed("gatekeeper", out="assessments disabled\n", code=1)

        doc = self.scan()

        self.assertEqual((self.snapshot()["posture"]["gatekeeper"], self.snapshot()["errors"]), ("off", []))
        self.assertEqual(self.finding(doc, "posture:gatekeeper:off")["severity"], "critical")

        self.mac.respond_fixed("gatekeeper", err="spctl: internal error\n", code=1)
        self.scan(now=NOW + timedelta(hours=1))

        self.assertEqual(self.snapshot()["posture"]["gatekeeper"], "unknown")
        self.assertEqual(self.snapshot()["errors"], [
            {"collector": "posture.gatekeeper", "message": "gatekeeper exited 1: spctl: internal error"}])


class BrewCoverageTest(ScanCase):
    def test_advisories_of_formulae_brew_vulns_did_not_check_are_carried_not_resolved(self):
        # brew vulns names a formula in full in findings, skipped_formulae and outdated_without_sbom, and by its
        # short name in the keys of unscanned_formulae.
        self.mac.brew_vulns([
            formula("examplelib", "1.0.0", [vuln("CVE-2099-0104", "HIGH", fixed=["1.0.1"])]),
            formula("otherlib", "2.0.0", [vuln("CVE-2099-0105", "HIGH", fixed=["2.0.1"])]),
            formula("example/tap/tapformula", "3.0.0", [vuln("CVE-2099-0106", "LOW")]),
            formula("example/tap/untrustedlib", "4.0.0", [vuln("CVE-2099-0110", "LOW")]),
            formula("stalelib", "5.0.0", [vuln("CVE-2099-0111", "HIGH", fixed=["5.0.1"])]),
        ])
        self.mac.respond("brew", "outdated --json=v2 --greedy", out=json.dumps({"casks": [], "formulae": [
            {"name": "examplelib", "installed_versions": ["1.0.0"], "current_version": "1.0.3", "pinned": False}]}))
        first = self.scan()
        self.assertEqual(self.finding(first, "brew-vuln:examplelib:CVE-2099-0104")["formula"]["upgrade_to"], "1.0.3")

        # examplelib went to 1.0.3 outside the scan; nothing is outdated now.
        self.mac.respond("brew", "outdated --json=v2 --greedy", out=json.dumps({"casks": [], "formulae": []}))
        self.mac.brew_vulns([], complete=False, skipped=["example/tap/tapformula"], outdated_without_sbom=["stalelib"],
                            unscanned={"examplelib": "untrusted_tap", "untrustedlib": "untrusted_tap"})
        second = self.scan(now=NOW + timedelta(days=1))

        for fingerprint in ("brew-vuln:examplelib:CVE-2099-0104", "brew-vuln:example/tap/tapformula:CVE-2099-0106",
                            "brew-vuln:example/tap/untrustedlib:CVE-2099-0110", "brew-vuln:stalelib:CVE-2099-0111"):
            with self.subTest(fingerprint=fingerprint):
                carried = self.finding(second, fingerprint)
                self.assertEqual((carried["status"], carried["carried_from"]), ("unchanged", "2026-11-20T09:00:00Z"))
        self.assertEqual([r["fingerprint"] for r in second["resolved"]], ["brew-outdated", "brew-vuln:otherlib:CVE-2099-0105"])
        carried = self.finding(second, "brew-vuln:examplelib:CVE-2099-0104")
        self.assertEqual((carried["fix"], carried["formula"]["upgrade_to"]), (
            "Carried from an earlier scan; examplelib is not outdated now, so recheck this advisory once brew vulns "
            "checks examplelib again.", None))
        self.assertEqual(json.loads(self.read("snapshot.json"))["brew"]["vulns"]["outdated_without_sbom"], ["stalelib"])
        self.assertEqual(self.finding(second, "coverage:brew-vulns-incomplete")["evidence"], (
            "complete=false; 4 not checked: example/tap/tapformula (skipped), examplelib (untrusted_tap), "
            "untrustedlib (untrusted_tap), stalelib (installed version unknown)."))

        self.mac.respond("brew", "vulns --json", out="", err="Error: OSV is unreachable", code=1)
        third = self.scan(now=NOW + timedelta(days=2))

        carried = self.finding(third, "brew-vuln:stalelib:CVE-2099-0111")
        self.assertEqual((carried["carried_from"], carried["fix"], carried["formula"]["upgrade_to"]), (
            "2026-11-20T09:00:00Z",
            "Carried from an earlier scan; stalelib is not outdated now, so recheck this advisory once brew vulns "
            "checks stalelib again.", None))


class ManagementTest(ScanCase):
    def test_system_extensions_are_read_without_their_header_rows(self):
        self.mac.respond_fixed("systemextensionsctl", out=(
            "1 extension(s)\n"
            "--- com.apple.system_extension.network_extension\n"
            "enabled\tactive\tteamID\tbundleID (version)\tname\t[state]\n"
            "*\t*\tEXAMPLE123\tcom.example.filter (1.0/1)\tExample Network Filter\t[activated enabled]\n"))
        self.mac.respond_fixed("profiles", out="Enrolled via DEP: No\nMDM enrollment: Yes (User Approved)\n")

        self.scan()

        self.assertEqual(json.loads(self.read("snapshot.json"))["management"],
                         {"mdm_enrolled": True, "system_extensions": ["Example Network Filter"]})


class BrewTest(ScanCase):
    def snapshot(self):
        return json.loads(self.read("snapshot.json"))

    def test_absent_brew_gives_no_brew_findings(self):
        self.mac.sources["brew"] = None
        self.mac.respond("launchctl", "print system/com.openssh.sshd", out="loaded\n")

        doc = self.scan()

        self.assertEqual(self.snapshot()["brew"], {"present": False, "installed": None, "outdated": None, "vulns": None})
        self.assertEqual(self.snapshot()["errors"], [])
        self.assertEqual(self.fingerprints(doc), ["sharing:remote_login"])
        self.assertIn("| Homebrew | not installed |", self.read("report.md"))

    def test_vulns_exit_1_with_json_is_parsed(self):
        self.mac.brew_vulns([formula("examplelib", "1.0.0", [vuln("CVE-2099-0101", "HIGH", fixed=["1.0.1"])])], code=1)

        doc = self.scan()

        self.assertEqual(self.snapshot()["errors"], [])
        self.assertEqual(self.finding(doc, "brew-vuln:examplelib:CVE-2099-0101")["severity"], "high")

    def test_vulns_nonzero_without_json_is_an_error(self):
        self.mac.respond("brew", "vulns --json", out="", err="Error: Unknown command: vulns", code=1)

        doc = self.scan()

        self.assertIsNone(self.snapshot()["brew"]["vulns"])
        self.assertEqual(self.snapshot()["errors"], [
            {"collector": "brew.vulns", "message": "brew vulns exited 1 without JSON on stdout: Error: Unknown command: vulns"}])
        self.assertEqual(self.finding(doc, "coverage:collector:brew.vulns")["severity"], "info")

    def test_the_fix_offers_an_upgrade_only_when_homebrew_has_a_newer_version(self):
        # brew outdated and brew vulns both name a formula from a tap in full; the tap's otherlib is not the core one.
        self.mac.respond("brew", "outdated --json=v2 --greedy", out=json.dumps({"casks": [], "formulae": [
            {"name": "examplelib", "installed_versions": ["1.0.0"], "current_version": "1.0.3", "pinned": False},
            {"name": "example/tap/otherlib", "installed_versions": ["2.0.0"], "current_version": "2.0.5", "pinned": False},
            {"name": "pinnedlib", "installed_versions": ["3.0.0"], "current_version": "3.0.4", "pinned": True}]}))
        # Upgrading examplelib from 1.0.0 to 1.0.3 reaches 1.0.1, stays below 2.0.0, and cannot be compared with a fix
        # commit. Of 0.9.5 and 1.0.5, only 1.0.5 is above the installed 1.0.0, so 1.0.3 stays below the fix of this
        # release line. 1.0.3 lies between 1.0.2 and 1.1.5, the fixes of two release lines, so either may apply.
        self.mac.brew_vulns([
            formula("examplelib", "1.0.0", [vuln("CVE-2099-0107", "HIGH", fixed=["1.0.1"]),
                                            vuln("CVE-2099-0112", "HIGH", fixed=["2.0.0"]),
                                            vuln("CVE-2099-0113", "HIGH", fixed=["0123456789abcdef0123456789abcdef01234567"]),
                                            vuln("CVE-2099-0114", "HIGH", fixed=["0.9.5", "1.0.5"]),
                                            vuln("CVE-2099-0115", "HIGH", fixed=["1.0.2", "1.1.5"])]),
            formula("otherlib", "2.0.0", [vuln("CVE-2099-0108", "HIGH", fixed=["2.0.1"])]),
            formula("pinnedlib", "3.0.0", [vuln("CVE-2099-0109", "HIGH", fixed=["3.0.1"])]),
        ])

        doc = self.scan()

        self.assertEqual([(o["name"], o["pinned"]) for o in self.snapshot()["brew"]["outdated"]],
                         [("examplelib", False), ("example/tap/otherlib", False), ("pinnedlib", True)])
        pinned = self.finding(doc, "brew-vuln:pinnedlib:CVE-2099-0109")
        self.assertEqual((pinned["fix"], pinned["formula"]["upgrade_to"]), (
            "pinnedlib is pinned at 3.0.0, so brew upgrade leaves it; Homebrew has 3.0.4. "
            "Run `brew unpin pinnedlib` yourself if you mean to upgrade it.", None))
        self.assertEqual(self.finding(doc, "brew-outdated")["evidence"],
                         "Formulae: examplelib, example/tap/otherlib, pinnedlib (pinned). Casks: none.")

        upgrade = self.finding(doc, "brew-vuln:examplelib:CVE-2099-0107")
        self.assertEqual((upgrade["fix"], upgrade["formula"]), (
            "brew upgrade examplelib (1.0.0 to 1.0.3): fixed by the upgrade",
            {"name": "examplelib", "version": "1.0.0", "fixed_versions": ["1.0.1"], "upgrade_to": "1.0.3", "upgrade": "reaches-fix"}))
        self.assertEqual([(f["fix"], f["formula"]["upgrade"]) for f in (
            self.finding(doc, "brew-vuln:examplelib:" + advisory)
            for advisory in ("CVE-2099-0112", "CVE-2099-0113", "CVE-2099-0114", "CVE-2099-0115"))], [
            ("brew upgrade examplelib (1.0.0 to 1.0.3): not fixed by the upgrade", "short-of-fix"),
            ("brew upgrade examplelib (1.0.0 to 1.0.3): fix unverified", "fix-unverified"),
            ("brew upgrade examplelib (1.0.0 to 1.0.3): not fixed by the upgrade", "short-of-fix"),
            ("brew upgrade examplelib (1.0.0 to 1.0.3): fix unverified", "fix-unverified"),
        ])
        self.assertIn("| examplelib | 1.0.0 | 5 high | unknown | no | brew upgrade examplelib to 1.0.3: 1 fixed by the upgrade, "
                      "2 not fixed by the upgrade, 2 fix unverified |", self.read("report.md"))
        waiting = self.finding(doc, "brew-vuln:otherlib:CVE-2099-0108")
        self.assertEqual((waiting["fix"], waiting["formula"]["upgrade_to"]), (
            "Homebrew has no newer version of otherlib yet. Remove it if you do not need it.", None))

        self.mac.respond("brew", "outdated --json=v2 --greedy", err="Error: outdated failed", code=1)
        doc = self.scan(now=NOW + timedelta(hours=1))

        unknown = self.finding(doc, "brew-vuln:examplelib:CVE-2099-0107")
        self.assertEqual((unknown["fix"], unknown["formula"]["upgrade_to"]), (
            "Homebrew's list of outdated formulae could not be read: run `brew outdated examplelib` "
            "to see whether it has a newer version.", None))

    def test_an_advisory_found_at_homebrews_version_is_not_fixed_by_the_upgrade(self):
        # brew vulns cannot tell stalelib's installed version (outdated_without_sbom), so it checked Homebrew's 2.0.0,
        # the upgrade target, and found it affected: neither advisory is fixed by upgrading to it.
        self.mac.respond("brew", "outdated --json=v2 --greedy", out=json.dumps({"casks": [], "formulae": [
            {"name": "stalelib", "installed_versions": ["1.0.0"], "current_version": "2.0.0", "pinned": False}]}))
        self.mac.brew_vulns([formula("stalelib", "1.0.0", [
            vuln("CVE-2099-0116", "HIGH", fixed=["1.5.0"]),
            vuln("CVE-2099-0117", "HIGH", fixed=["0123456789abcdef0123456789abcdef01234567"]),
        ])], outdated_without_sbom=["stalelib"])

        doc = self.scan()

        self.assertEqual([(f["fix"], f["formula"]["upgrade"]) for f in (
            self.finding(doc, "brew-vuln:stalelib:" + advisory) for advisory in ("CVE-2099-0116", "CVE-2099-0117"))], [
            ("brew upgrade stalelib (1.0.0 to 2.0.0): not fixed by the upgrade", "short-of-fix"),
            ("brew upgrade stalelib (1.0.0 to 2.0.0): not fixed by the upgrade", "short-of-fix"),
        ])

    def test_fixed_versions_and_upstream_commits_are_listed_and_other_values_dropped(self):
        self.mac.brew_vulns([formula("examplelib", "1.0.0", [
            vuln("CVE-2099-0102", "HIGH", fixed=["1.0.1", "0123456789abcdef0123456789abcdef01234567", "see the advisory"]),
            vuln("CVE-2099-0103", "SEVERE", fixed=["v1.0.2-rc.1"]),
        ])])

        doc = self.scan()

        self.assertEqual(self.finding(doc, "brew-vuln:examplelib:CVE-2099-0102")["evidence"],
                         "brew vulns rates it HIGH; fixed in 1.0.1, upstream fix commit 0123456789ab.")
        unrated = self.finding(doc, "brew-vuln:examplelib:CVE-2099-0103")
        self.assertEqual((unrated["severity"], unrated["evidence"]), ("medium", "brew vulns rates it UNKNOWN; fixed in v1.0.2-rc.1."))
        self.assertEqual(self.snapshot()["errors"], [
            {"collector": "brew.vulns", "message": "dropped 1 fixed version of CVE-2099-0102 that is neither a version nor a 40-hex commit"},
            {"collector": "brew.vulns", "message": "read the severity of CVE-2099-0103 as UNKNOWN: it is not CRITICAL, HIGH, MEDIUM, MODERATE or LOW"},
        ])

    def test_unlistable_casks_keep_the_formula_list(self):
        self.mac.respond("brew", "list --cask --versions", err="Error: Cask 'gone-cask' is unavailable: No Cask with this name exists.", code=1)

        self.scan()

        snapshot = self.snapshot()
        self.assertEqual(snapshot["brew"]["installed"], [
            {"name": "examplelib", "version": "1.0.0", "cask": False},
            {"name": "otherlib", "version": "2.0.0", "cask": False},
        ])
        self.assertEqual(snapshot["errors"], [{"collector": "brew.installed", "message": "brew exited 1: Error: Cask 'gone-cask' is unavailable: No Cask with this name exists."}])

    def test_incomplete_vulns_scan_lists_what_it_missed(self):
        self.mac.brew_vulns([], complete=False, skipped=["skipped-one", "skipped-two"],
                            unscanned={"tap-formula": "untrusted_tap"})

        doc = self.scan()

        coverage = self.finding(doc, "coverage:brew-vulns-incomplete")
        self.assertEqual(coverage["evidence"],
                         "complete=false; 3 not checked: skipped-one (skipped), skipped-two (skipped), tap-formula (untrusted_tap).")


if __name__ == "__main__":
    unittest.main()
