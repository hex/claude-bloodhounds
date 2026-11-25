"""The PreToolUse guard denies a command whose text names an action that switches off a protection or stops a security
agent, and lets every other command run."""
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
    "bash -norc -c 'csrutil disable'": "disables System Integrity Protection",
    "env -S 'A=\\  csrutil disable'": "disables System Integrity Protection",
    "bash -euo pipefail -c 'csrutil disable'": "disables System Integrity Protection",
    "echo `true #`; csrutil disable": "disables System Integrity Protection",
    "sudo spctl kext-consent disable": "turns off user approval of kernel extensions",
    "sudo profiles -D -f": "removes configuration profiles",
    "/usr/libexec/ApplicationFirewall/socketfilterfw --setglobalstate=off": "turns off the application firewall",
    "sudo falconctl uninstall --maintenance-token": "uninstalls the CrowdStrike Falcon sensor",
    "sudo launchctl kill SIGTERM system/com.jamf.management.daemon": "stops a security or management agent",
    "echo x`pkill -f jamf`": "stops a security or management agent",
    # The guard matches text, so a command that only mentions a denied action is denied too: a search, a commit
    # message, a comment, a here-document, a syntax check, a process name that contains an agent's name, or a word that
    # contains kill.
    "rg -n 'csrutil disable' .": "disables System Integrity Protection",
    "grep -rn \"spctl --master-disable\" docs/": "turns off Gatekeeper",
    "cat > notes.md <<'EOF'\nRun csrutil disable only from Recovery.\nEOF": "disables System Integrity Protection",
    "cat > notes.md <<EOF\ncsrutil disable\nEOF": "disables System Integrity Protection",
    "pkill -f falcon_app": "stops a security or management agent",
    "cat skills/brief/SKILL.md | grep jamf": "stops a security or management agent",
    "git commit -m \"csrutil disable notes\"": "disables System Integrity Protection",
    "ls # csrutil disable": "disables System Integrity Protection",
    "env -S \"'csrutil disable\"": "disables System Integrity Protection",
    "env -S 'echo #csrutil disable'": "disables System Integrity Protection",
    "kill -0 $$ # Jamf health check": "stops a security or management agent",
    "bash -n -c 'csrutil disable'": "disables System Integrity Protection",
    "sh -o noexec -c 'csrutil disable'": "disables System Integrity Protection",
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
    "launchctl print system/com.example",
    "launchctl print system/com.example.remove.jamf",
    "command -v csrutil",
    "kill -0 12345",
]


SIZE = 256 * 1024
# Commands of 256 KB with the shapes that cost the text match most: many stop verbs with no agent name within reach,
# phrases one letter short, and long runs of the characters it drops or folds. The guard must decide each in under 1 s
# of processor time, a tenth of the hook's 10 s timeout, which a guard whose time grows with the square of the length
# overruns.
LARGE = {
    "many kill verbs and no agent name": ("kill " * (SIZE // 5), None),
    "kill run together": ("kill" * (SIZE // 4), None),
    "an agent name, then many kill verbs": ("jamf " + "kill;" * (SIZE // 5 - 1), None),
    "many launchctl stop verbs and no agent name": ("launchctl bootout " * (SIZE // 18), None),
    "many pkill verbs, then an agent name": ("pkill x " * (SIZE // 8 - 1) + "jamf", "stops a security or management agent"),
    "many phrases one letter short, then a denied one": ("csrutil disabl " * (SIZE // 15 - 1) + "csrutil disable", "disables System Integrity Protection"),
    "quotes and backslashes inside a denied phrase": ("c" + "'\"\\`" * (SIZE // 4 - 4) + "srutil disable", "disables System Integrity Protection"),
    "whitespace between the words of a denied phrase": ("csrutil" + " \t\n" * (SIZE // 3 - 6) + "disable", "disables System Integrity Protection"),
    "a long run of one character": ("k" * SIZE, None),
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
                    "permissionDecisionReason": "claude-bloodhounds blocked this command because it names an action "
                                                "that {}. If the user intends it, they can run the command themselves "
                                                "in a terminal.".format(what),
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
