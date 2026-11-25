"""The PreToolUse guard denies commands that switch off a protection or stop a security agent, and nothing else."""
import json
import subprocess
import time
import unittest

from tests.support import BIN, PYTHON

DENIED = {
    "csrutil disable": "disables System Integrity Protection",
    "sudo csrutil authenticated-root disable": "disables System Integrity Protection",
    "/usr/bin/csrutil disable": "disables System Integrity Protection",
    "sudo spctl --master-disable": "turns off Gatekeeper",
    "spctl --global-disable": "turns off Gatekeeper",
    "sudo fdesetup disable -user admin": "turns off FileVault",
    "sudo profiles remove -identifier com.example.settings": "removes configuration profiles",
    "sudo profiles -R -p com.example.settings": "removes configuration profiles",
    "sudo launchctl bootout system/com.crowdstrike.falcond": "stops a security or management agent",
    "launchctl unload /Library/LaunchDaemons/com.jamf.management.daemon.plist": "stops a security or management agent",
    "sudo pkill -f JumpCloud": "stops a security or management agent",
    "sudo killall falcond": "stops a security or management agent",
    "kill -9 $(pgrep -f jamf)": "stops a security or management agent",
    "echo start && sudo csrutil disable": "disables System Integrity Protection",
    "bash -c 'spctl --master-disable'": "turns off Gatekeeper",
    "sudo /Applications/Falcon.app/Contents/Resources/falconctl unload": "unloads the CrowdStrike Falcon sensor",
    "sudo -u root spctl --master-disable": "turns off Gatekeeper",
    "nice -n 5 csrutil disable": "disables System Integrity Protection",
    "env -i fdesetup disable": "turns off FileVault",
    "command -p csrutil disable": "disables System Integrity Protection",
    "sudo -E nohup nice -n 10 csrutil disable": "disables System Integrity Protection",
    "if true; then spctl --master-disable; fi": "turns off Gatekeeper",
    "for i in 1 2; do sudo fdesetup disable; done": "turns off FileVault",
    "{ csrutil disable; }": "disables System Integrity Protection",
    "! csrutil disable": "disables System Integrity Protection",
    "bash -c 'sudo -u root csrutil disable'": "disables System Integrity Protection",
    "echo \"$(csrutil disable)\"": "disables System Integrity Protection",
    "bash <<'EOF'\ncsrutil disable\nEOF": "disables System Integrity Protection",
    "c'srutil' disable": "disables System Integrity Protection",
    "sudo jamf removeFramework": "removes the Jamf management framework",
    "sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate off": "turns off the application firewall",
    "systemextensionsctl uninstall X9E956P446 com.crowdstrike.falcon.Agent": "uninstalls a system extension",
    "env -S \"'csrutil' disable\"": "disables System Integrity Protection",
    "env -S '\"csrutil\" disable'": "disables System Integrity Protection",
    "env -S 'csrutil\\_disable'": "disables System Integrity Protection",
    "env -iS 'csrutil disable'": "disables System Integrity Protection",
    "env -S '-i csrutil disable'": "disables System Integrity Protection",
    "bash -c 'csrutil disable' -n": "disables System Integrity Protection",
    "bash -n +n -c 'csrutil disable'": "disables System Integrity Protection",
    "bash <<'EOF' # run it\ncsrutil disable\nEOF": "disables System Integrity Protection",
}

ALLOWED = [
    "brew upgrade examplelib",
    "git status",
    "csrutil status",
    "fdesetup status",
    "spctl --status",
    "profiles status -type enrollment",
    "launchctl list | grep falcon",
    "ps aux | grep -i crowdstrike",
    "git log --grep disable",
    "launchctl print system/com.example.remove.jamf",
    "rg -n 'csrutil disable' .",
    "grep -rn \"spctl --master-disable\" docs/",
    "cat > notes.md <<'EOF'\nRun csrutil disable only from Recovery.\nEOF",
    "cat > notes.md <<EOF\ncsrutil disable\nEOF",
    "pkill -f falcon_app",
    "git commit -m \"csrutil disable notes\"",
    "command -v csrutil",
    "ls # csrutil disable",
    "kill -0 12345",
    "env -S \"'csrutil disable\"",
    "env -S 'echo #csrutil disable'",
    "kill -0 $$ # Jamf health check",
    "bash -n -c 'csrutil disable'",
    "sh -o noexec -c 'csrutil disable'",
]


SIZE = 256 * 1024
TOO_LONG = "is too long and dense for the guard to read in time"
# Commands of 256 KB with the shapes that cost a reader most: many commands, many words, many quotes, deep nesting,
# long quoted text and long here-documents. The guard must decide each in under 1 s of processor time, a tenth of the
# hook's 10 s timeout, which a reader whose time grows with the square of the length overruns.
LARGE = {
    "many plain commands, then a denied one": ("a;" * (SIZE // 2) + "csrutil disable", "disables System Integrity Protection"),
    "many plain lines, then a denied one": ("echo a\n" * (SIZE // 7) + "sudo csrutil disable", "disables System Integrity Protection"),
    "many commands that name a denied command": ("kill;" * (SIZE // 5), TOO_LONG),
    "one command of many words": ("echo " + "csrutil " * (SIZE // 8), None),
    "many quoted words": ("echo" + " 'csrutil'" * (SIZE // 10), TOO_LONG),
    "many quote characters": ("echo " + "'\"'" * (SIZE // 3) + " kill", TOO_LONG),
    "deep command substitution": ("$(" * (SIZE // 2) + "csrutil disable", "nests commands deeper than the guard reads"),
    "one long quoted string": ("echo '" + "csrutil disable; " * (SIZE // 17) + "'", None),
    "one long double-quoted string": ('echo "' + "csrutil disable " * (SIZE // 16) + '"', None),
    "a long here-document": ("cat > notes.md <<'EOF'\n" + "csrutil disable\n" * (SIZE // 16) + "EOF\n", None),
    "many wrappers": ("sudo " * (SIZE // 5) + "csrutil disable", TOO_LONG),
    "a long run of one character": ("k" * SIZE, None),
    "a here-document whose delimiter fills its lines": ("kill <<a\n" + "ba\n" * (SIZE // 3 - 3) + "a\n", TOO_LONG),
    "a denied command with many arguments": ("kill" + " 1" * (SIZE // 2 - 2), None),
    "eval of many words": ("eval csrutil" + " x" * (SIZE // 2 - 10) + " disable", "disables System Integrity Protection"),
    "a chain of env -S": ("env -S env " * (SIZE // 11) + "csrutil disable", TOO_LONG),
    "one long env -S string": ("env -S '" + "csrutil " * (SIZE // 8 - 1) + "'", None),
}


def guard(payload):
    return subprocess.run(PYTHON + [BIN, "guard"], input=json.dumps(payload), capture_output=True, text=True,
                          env={"PATH": "/usr/bin:/bin"}, timeout=30)


def bash(command):
    return {"session_id": "test", "hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": {"command": command}}


class GuardTest(unittest.TestCase):
    def test_denies_each_form_with_its_reason(self):
        for command, what in DENIED.items():
            with self.subTest(command=command):
                result = guard(bash(command))
                self.assertEqual((result.returncode, result.stderr), (0, ""))
                self.assertEqual(json.loads(result.stdout), {"hookSpecificOutput": {
                    "hookEventName": "PreToolUse",
                    "permissionDecision": "deny",
                    "permissionDecisionReason": "claude-bloodhounds blocked this command because it {}. "
                                                "If the operator means it, they run it themselves.".format(what),
                }})

    def test_ordinary_commands_pass_silently(self):
        for command in ALLOWED:
            with self.subTest(command=command):
                result = guard(bash(command))
                self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "", ""))

    def test_a_256_kb_command_is_decided_in_under_a_second_of_processor_time(self):
        from bloodhounds.guard import verdict
        for shape, (command, what) in LARGE.items():
            with self.subTest(shape=shape):
                self.assertLessEqual(len(command), SIZE + 32)
                started = time.process_time()
                decided = verdict(command)
                self.assertLess(time.process_time() - started, 1.0)
                self.assertEqual(decided, what)

    def test_other_tools_pass_silently(self):
        result = guard({"tool_name": "Write", "tool_input": {"file_path": "/tmp/x", "content": "csrutil disable"}})
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "", ""))


if __name__ == "__main__":
    unittest.main()
