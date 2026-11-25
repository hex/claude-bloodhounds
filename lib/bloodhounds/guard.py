"""PreToolUse guard for Bash: denies commands that switch off a macOS protection or stop a security agent.

It matches a command word where a command starts: the start of the line, after ; & | ( ` $( or a quote,
past sudo, env, exec, nohup, command, time, nice and VAR=value prefixes. A quoted string that starts with
one of these commands is denied too, so `bash -c 'csrutil disable'` is caught. It is a guardrail
against a mistaken command, not a sandbox: a command built at run time gets past it.
"""
import json
import re
import sys

START = r"(?:^|[;&|(`'\"\n]|\$\()\s*"
PREFIXES = r"(?:(?:sudo(?:\s+-\S+)*|env|exec|nohup|command|time|nice|[A-Za-z_][A-Za-z0-9_]*=\S*)\s+)*"
REST = r"[^;&|\n]*"
AGENTS = r"(?:falcon|crowdstrike|jamf|jumpcloud)"


def command(word):
    return START + PREFIXES + r"(?:\S*/)?" + word + r"\b"


RULES = tuple((re.compile(pattern, re.IGNORECASE), what) for pattern, what in (
    (command("csrutil") + REST + r"\bdisable\b", "disables System Integrity Protection"),
    (command("spctl") + REST + r"--(?:master|global)-disable\b", "turns off Gatekeeper"),
    (command("fdesetup") + REST + r"\bdisable\b", "turns off FileVault"),
    (command("profiles") + REST + r"(?:\bremove\b|\s-[RD]\b)", "removes configuration profiles"),
    (command("launchctl") + REST + r"\b(?:bootout|unload|remove|disable|kill)\b" + REST + AGENTS,
     "stops a security or management agent"),
    (command("(?:kill|pkill|killall)") + REST + AGENTS, "stops a security or management agent"),
    (command("falconctl") + REST + r"\b(?:unload|uninstall)\b", "unloads the CrowdStrike Falcon sensor"),
))


def verdict(text):
    """The reason to deny the command, or None to let it run."""
    for pattern, what in RULES:
        if pattern.search(text):
            return what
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
            "permissionDecisionReason": "claude-bloodhounds blocked this command because it {}. "
                                        "If the operator means it, they run it themselves.".format(what),
        }}) + "\n")
    return 0
