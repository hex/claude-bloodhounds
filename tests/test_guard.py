"""The PreToolUse guard denies commands that switch off a protection or stop a security agent, and nothing else."""
import json
import subprocess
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
]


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

    def test_other_tools_pass_silently(self):
        result = guard({"tool_name": "Write", "tool_input": {"file_path": "/tmp/x", "content": "csrutil disable"}})
        self.assertEqual((result.returncode, result.stdout, result.stderr), (0, "", ""))


if __name__ == "__main__":
    unittest.main()
