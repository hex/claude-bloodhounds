"""The diff against the previous scan: stable fingerprints, nothing new twice, suppressions that expire."""
import json
import unittest
from datetime import timedelta

from bloodhounds.store import parse_time, utc_now
from tests.support import NOW, ScanCase, formula, vuln

SSH_LOADED = "system/com.openssh.sshd = {\n}\n"


class DiffTest(ScanCase):
    def test_same_state_twice_has_nothing_new_the_second_time(self):
        self.mac.respond("launchctl", "print system/com.openssh.sshd", out=SSH_LOADED)
        self.mac.brew_vulns([formula("examplelib", "1.0.0", [vuln("CVE-2099-0201", "MEDIUM", fixed=["1.0.2"])])])

        first = self.scan()
        second = self.scan(now=NOW + timedelta(hours=1))

        self.assertEqual(first["counts"]["new"], 2)
        self.assertEqual(second["counts"]["new"], 0)
        self.assertEqual({f["status"] for f in second["findings"]}, {"unchanged"})
        self.assertEqual(second["resolved"], [])

    def test_listener_keeps_its_fingerprint_when_its_pid_changes(self):
        self.mac.respond_fixed("firewall", out="Firewall is disabled. (State = 0)\n")
        self.mac.listeners([("exampled", "*:5000", "other"), ("exampled", "*:5000", "other")])
        first = self.scan()
        self.assertEqual(self.finding(first, "listener:any:5000:exampled")["status"], "new")

        self.mac.listeners([("exampled", "*:5000", "other")])
        second = self.scan(now=NOW + timedelta(hours=1))

        self.assertEqual(self.finding(second, "listener:any:5000:exampled")["status"], "unchanged")
        self.assertEqual(second["counts"]["new"], 0)

    def test_apple_process_on_any_interface_is_not_a_finding(self):
        self.mac.respond_fixed("firewall", out="Firewall is disabled. (State = 0)\n")
        self.mac.listeners([("ControlCenter", "*:7000", "apple")])

        doc = self.scan()

        self.assertEqual(self.fingerprints(doc), ["posture:firewall:off"])

    def test_whether_a_listener_is_apples_comes_from_its_executable_not_its_argv0(self):
        self.mac.respond_fixed("firewall", out="Firewall is disabled. (State = 0)\n")
        self.mac.listeners([("exampled", "*:5000", "other", "/usr/sbin/exampled"),
                            ("sleep", "*:5001", "apple", "/opt/example/sleeper")])

        doc = self.scan()

        self.assertEqual(self.fingerprints(doc), ["listener:any:5000:exampled", "posture:firewall:off"])

        self.mac.processes[-1].kill()
        self.mac.processes[-1].wait()
        doc = self.scan(now=NOW + timedelta(hours=1))

        self.assertEqual(self.finding(doc, "listener:any:5001:sleep")["evidence"],
                         "sleep (its executable could not be read) listens on *:5001 and the firewall is off.")

    def test_suppressed_finding_is_not_new_until_the_suppression_expires(self):
        self.mac.respond("launchctl", "print system/com.openssh.sshd", out=SSH_LOADED)
        self.scan()

        result = self.cli("suppress", "sharing:remote_login", "--reason", "used for backups", "--days", "2")
        self.assertEqual((result.returncode, result.stderr), (0, ""))
        rule = json.loads(self.read("suppressions.json"))["sharing:remote_login"]
        self.assertEqual(rule["reason"], "used for backups")
        self.assertEqual(result.stdout, "bloodhounds: sharing:remote_login suppressed until {}.\n".format(rule["until"]))
        self.assertAlmostEqual((parse_time(rule["until"]) - utc_now()).total_seconds(), 2 * 86400, delta=120)

        self.mac.respond("launchctl", "print system/com.openssh.sshd", code=113)
        self.scan(now=NOW + timedelta(hours=1))
        self.mac.respond("launchctl", "print system/com.openssh.sshd", out=SSH_LOADED)
        during = self.scan(now=NOW + timedelta(hours=2))
        expiry = parse_time(rule["until"])
        after = self.scan(now=expiry + timedelta(seconds=1))
        later = self.scan(now=expiry + timedelta(hours=1))

        self.assertEqual(self.finding(during, "sharing:remote_login")["status"], "suppressed")
        self.assertEqual((during["counts"]["new"], during["counts"]["suppressed"], during["counts"]["high"]), (0, 1, 0))
        self.assertEqual(self.finding(after, "sharing:remote_login")["status"], "new")
        self.assertEqual(self.finding(later, "sharing:remote_login")["status"], "unchanged")

    def test_suppressing_an_unknown_fingerprint_fails(self):
        self.scan()

        result = self.cli("suppress", "sharing:nothing", "--reason", "typo", "--days", "2")

        self.assertEqual((result.returncode, result.stdout), (2, ""))
        self.assertEqual(result.stderr, "bloodhounds: the last scan has no finding 'sharing:nothing'; copy the fingerprint from report.md\n")


if __name__ == "__main__":
    unittest.main()
