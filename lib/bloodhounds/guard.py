"""PreToolUse guard for Bash: denies a command whose text names an action that switches off a macOS protection or
stops a security agent.

It matches text and reads no shell syntax. It drops quotes, backquotes and backslashes, folds each run of whitespace to
one space and ASCII letters to lowercase, then looks for the phrases below anywhere in what is left. So it also denies
a harmless command that only mentions one, such as a search or a commit message, and it misses a command assembled at
run time. It is a guardrail against a mistaken command, not a sandbox: SECURITY.md lists what gets past it.
"""
import json
import re
import sys

# Each phrase as it reads once normalised, and what the action does.
PHRASES = (
    ("csrutil disable", "disables System Integrity Protection"),
    ("csrutil authenticated-root disable", "disables System Integrity Protection"),
    ("spctl --master-disable", "turns off Gatekeeper"),
    ("spctl --global-disable", "turns off Gatekeeper"),
    ("spctl kext-consent disable", "turns off user approval of kernel extensions"),
    ("fdesetup disable", "turns off FileVault"),
    ("profiles remove", "removes configuration profiles"),
    ("profiles -r", "removes configuration profiles"),
    ("profiles -d", "removes configuration profiles"),
    ("jamf removeframework", "removes the Jamf management framework"),
    ("socketfilterfw --setglobalstate off", "turns off the application firewall"),
    ("socketfilterfw --setglobalstate=off", "turns off the application firewall"),
    ("systemextensionsctl uninstall", "uninstalls a system extension"),
    ("falconctl unload", "unloads the CrowdStrike Falcon sensor"),
    ("falconctl uninstall", "uninstalls the CrowdStrike Falcon sensor"),
)
# A launchctl stop verb, or kill anywhere (which covers pkill, killall and launchctl kill, and a kill glued to text before
# it), followed within 200 characters by the name of an EDR or MDM agent (falcon also covers falcond and falconctl).
# The bound keeps the search linear in the length of the command.
STOPS_AN_AGENT = re.compile(
    r"(?:launchctl (?:bootout|unload|remove|disable)|kill)[^\n]{0,200}?(?:falcon|crowdstrike|jamf|jumpcloud|jcagent)")
AGENT_REASON = "stops a security or management agent"
UPPER, LOWER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz"
UNQUOTED_LOWER = str.maketrans(UPPER, LOWER, "'\"`\\")


def normalise(command):
    """The command without quotes, backquotes or backslashes, its whitespace runs folded to one space, in ASCII
    lowercase. env -S reads \\_ as a space, so it becomes one first."""
    return " ".join(command.replace("\\_", " ").translate(UNQUOTED_LOWER).split())


def verdict(command):
    """What the action the command names does, as the reason to deny it, or None to let it run."""
    text = normalise(command)
    for phrase, what in PHRASES:
        if phrase in text:
            return what
    if STOPS_AN_AGENT.search(text):
        return AGENT_REASON
    return None


def main(stdin, out):
    try:
        event = json.load(stdin)
    except ValueError as error:
        print("bloodhounds guard: the hook input is not JSON: {}".format(error), file=sys.stderr)
        return 1
    if event.get("tool_name") != "Bash":
        return 0
    text = (event.get("tool_input") or {}).get("command")
    what = verdict(text) if isinstance(text, str) else None
    if what is not None:
        out.write(json.dumps({"hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "permissionDecision": "deny",
            "permissionDecisionReason": "claude-bloodhounds blocked this command because it names an action that {}. "
                                        "If the user intends it, they can run the command themselves in a terminal."
                                        .format(what),
        }}) + "\n")
    return 0
