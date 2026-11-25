"""PreToolUse guard for Bash: denies commands that switch off a macOS protection or stop a security agent.

It reads a command as the shell would. It splits the text into simple commands, keeps quoted text, comments and
here-document bodies as data, and looks past shell keywords, assignments, redirections and the wrappers sudo, env,
nice, nohup, command, exec, time and xargs with their options. It also reads as commands the strings given to
bash -c (or sh, zsh, dash, ksh), eval and env -S, here-documents and here-strings fed to one of those shells, and
command substitutions. Only a command's own name and arguments meet the deny table. It is a guardrail against a
mistaken command, not a sandbox: SECURITY.md lists what gets past it.
"""
import json
import re
import sys

# Text that names none of these once quotes and backslashes are gone runs nothing denied; most commands stop here.
CANDIDATES = ("csrutil", "spctl", "fdesetup", "profiles", "launchctl", "kill", "falconctl", "jamf", "socketfilterfw",
              "systemextensionsctl")
CANDIDATE = re.compile("|".join(CANDIDATES))
DENIED_NAMES = frozenset(CANDIDATES + ("pkill", "killall"))
UPPER, LOWER = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz"
# ASCII lowercase keeps every character where it was, so positions in the lowered text hold in the text.
ASCII_LOWER = str.maketrans(UPPER, LOWER)
UNQUOTED_LOWER = str.maketrans(UPPER, LOWER, "'\"\\")
AGENTS = frozenset(("crowdstrike", "falcond", "falconctl", "jamf", "jamfsoftware", "jamfagent", "jamfdaemon", "jumpcloud"))
NOT_ALPHANUMERIC = re.compile(r"[^a-z0-9]+")
AGENT_REASON = "stops a security or management agent"
ASSIGNMENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\+?=")
# Stands in for text the shell fills in at run time: a variable, a command substitution.
RUNTIME = "\0"
# The pieces of shell the guard reads one by one before it gives up and denies, which bounds the time any command takes.
STEP_LIMIT = 20000
# Keywords, assignments, wrappers and their options the guard passes before a command's name.
PREFIX_LIMIT = 256
TOO_LONG = "is too long and dense for the guard to read in time"
NESTING_LIMIT = 32
TOO_DEEP = "nests commands deeper than the guard reads"

CODE, DOUBLE_QUOTED, HEREDOC = range(3)
SUBSTITUTION, BACKTICK_COMMAND = range(2)
CODE_TOKEN = re.compile(r"""
    ([^\S\n]+)                                                  # 1 blanks
  | (\d*(?:<<<|<<-|<<|<>|>>|>\||<&|>&|&>>|&>|<(?!\()|>(?!\()))  # 2 redirection
  | ([^\s;&|()<>'"\x60$\\]+)([^\S\n]+)?                         # 3 word text, 4 the blanks after it
  | (\n)                                                        # 5 newline
  | (;;&|;;|;&|;|&&|\|\||\|&|\||&)                              # 6 separator
  | ('[^']*'?)                                                  # 7 single-quoted text
  | (\$'(?:[^'\\]|\\.)*'?)                                      # 8 ANSI-C quoted text
  | (\$?")                                                      # 9 double quote
  | (\$\(|[<>]\()                                               # 10 command or process substitution
  | (\x60)                                                      # 11 backtick
  | (\()                                                        # 12 subshell
  | (\))                                                        # 13 end of a subshell or a substitution
  | (\$\{[^}]*\}?|\$(?:[A-Za-z_]\w*|[0-9@*#?$!-]))              # 14 expansion
  | (\\.?|\$)                                                   # 15 escaped character, or a lone $
""", re.X | re.S)
QUOTED_TOKEN = re.compile(r"""
    ([^"\\$\x60]+)                                              # 1 text
  | (")                                                         # 2 closing quote
  | (\$\()                                                      # 3 command substitution
  | (\x60)                                                      # 4 backtick
  | (\$\{[^}]*\}?|\$(?:[A-Za-z_]\w*|[0-9@*#?$!-]))              # 5 expansion
  | (\\.?|\$)                                                   # 6 escaped character, or a lone $
""", re.X | re.S)
# Plain words and blanks, read with one match and split in one call.
PLAIN_TEXT = re.compile(r"""[^;&|\n'"\x60$\\#()<>]+""")
# Plain commands with their separators: a run of them before the next candidate holds nothing to check.
PLAIN_STRETCH = re.compile(r"""[^'"\x60$\\#()<>]*""")
SEPARATORS = (";", "&", "|", "\n")

SHELLS = frozenset(("bash", "sh", "zsh", "dash", "ksh"))
KEYWORDS = frozenset(("if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!", "{", "}", "coproc"))
# Each wrapper runs the command after its options: its short options that take a value, and its long ones that do.
WRAPPERS = {
    "sudo": ("CDghpRrTtUu", ("chdir", "close-from", "command-timeout", "group", "host", "other-user", "prompt", "role",
                             "chroot", "type", "user")),
    "nice": ("n", ("adjustment",)),
    "nohup": ("", ()),
    "command": ("", ()),
    "exec": ("a", ()),
    "time": ("o", ()),
    "xargs": ("EIJLnPRSs", ()),
}
# env's options that take a value, and the backslash sequences of its -S string with the characters they stand for.
ENV_VALUE_OPTIONS = "CPSu"
ENV_ESCAPES = {"f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v", "#": "#", "$": "$", '"': '"', "'": "'",
               "\\": "\\"}
LAUNCHCTL_STOPS = frozenset(("bootout", "unload", "remove", "disable", "kill"))


class TooLong(Exception):
    """The command holds more shell tokens than the guard reads in its time budget."""


class TooDeep(Exception):
    """The command nests substitutions or shells deeper than the guard reads."""


class Command:
    """One simple command: its words after quote removal, its own text, and what it reads on stdin.

    stdin holds (text, expands) pairs: a here-document's body, with whether the shell expands it, or a here-string.
    """
    __slots__ = ("words", "source", "stdin")

    def __init__(self, words, source, stdin):
        self.words, self.source, self.stdin = words, source, stdin


class Reader:
    """Splits shell text into simple commands in one pass, reading command substitutions in place."""

    def __init__(self, text, state):
        self.text, self.state = text, state
        self.commands, self.frames, self.pending = [], [], []
        self.words, self.parts, self.stdin = [], [], []
        self.in_word = self.quoted = self.redirected = False
        self.target, self.parens, self.start, self.steps = None, 0, 0, 0

    def read(self, steps):
        """Reads the whole text; returns how many of the steps it was given are left."""
        self.steps = steps
        text, n, pos = self.text, len(self.text), 0
        candidates = CANDIDATE.finditer(text.translate(ASCII_LOWER))
        upcoming = next(candidates, None)
        stretch_end = 0
        while pos < n:
            self.steps -= 1
            if self.steps < 0:
                raise TooLong()
            if self.state != CODE:
                pos = self.quoted_token(QUOTED_TOKEN.match(text, pos))
                continue
            if not (self.words or self.in_word or self.redirected or self.pending):
                while upcoming is not None and upcoming.start() < pos:
                    upcoming = next(candidates, None)
                if pos >= stretch_end:
                    stretch_end = PLAIN_STRETCH.match(text, pos).end()
                limit = stretch_end if upcoming is None else min(stretch_end, upcoming.start())
                last = max(text.rfind(separator, pos, limit) for separator in SEPARATORS) if limit > pos else -1
                if last >= pos:
                    pos = self.start = last + 1
                    continue
            plain = PLAIN_TEXT.match(text, pos)
            if plain:
                pos = plain.end()
                self.plain_text(plain.group())
            else:
                pos = self.code_token(CODE_TOKEN.match(text, pos))
        while self.frames:
            self.pop(n)
        self.end_command(n)
        return self.steps

    def plain_text(self, text):
        """Plain words and blanks, with no quote, separator, substitution or comment in them."""
        pieces = text.split()
        if text[0].isspace():
            self.end_word()
        if not pieces:
            return
        self.parts.append(pieces[0])
        self.in_word = True
        ends_word = text[-1].isspace()
        if len(pieces) == 1 and not ends_word:
            return
        self.end_word()
        if ends_word:
            self.words += pieces[1:]
        elif len(pieces) > 1:
            self.words += pieces[1:-1]
            self.parts.append(pieces[-1])
            self.in_word = True

    def code_token(self, m):
        group, end = m.lastindex, m.end()
        if group == 3 or group == 4:
            word = m.group(3)
            if not self.in_word and word[0] == "#":
                self.end_command(m.start())
                newline = self.text.find("\n", m.start())
                self.start = len(self.text) if newline < 0 else newline
                return self.start
            self.parts.append(word)
            self.in_word = True
            if group == 4:
                self.end_word()
        elif group == 1:
            self.end_word()
        elif group == 6:
            self.end_command(m.start())
            self.start = end
        elif group == 5:
            self.end_command(m.start())
            if self.pending:
                end = self.read_heredocs(end)
            self.start = end
        elif group == 2:
            if self.in_word and "".join(self.parts).isdigit():
                self.parts, self.in_word = [], False
            self.end_word()
            self.redirected = True
            operator = m.group(2).lstrip("0123456789")
            self.target = operator if operator in ("<<", "<<-", "<<<") else ">"
        elif group == 7:
            token = m.group(7)
            self.parts.append(token[1:-1] if len(token) > 1 and token.endswith("'") else token[1:])
            self.in_word = self.quoted = True
        elif group == 9:
            self.in_word = self.quoted = True
            self.state = DOUBLE_QUOTED
        elif group == 10:
            self.push(SUBSTITUTION, end)
        elif group == 11:
            if self.frames and self.frames[-1][0] == BACKTICK_COMMAND:
                self.pop(m.start())
            else:
                self.push(BACKTICK_COMMAND, end)
        elif group == 12:
            self.end_command(m.start())
            self.parens += 1
            self.start = end
        elif group == 13:
            if not self.parens and self.frames and self.frames[-1][0] == SUBSTITUTION:
                self.pop(m.start())
            else:
                self.end_command(m.start())
                self.parens = max(self.parens - 1, 0)
                self.start = end
        elif group == 14:
            self.parts.append(RUNTIME)
            self.in_word = True
        elif group == 8:
            token = m.group(8)
            body = token[2:-1] if len(token) > 2 and token.endswith("'") else token[2:]
            self.parts.append(RUNTIME if "\\" in body else body)
            self.in_word = self.quoted = True
        else:
            token = m.group(15)
            if token != "\\\n":
                self.parts.append(token[-1])
                self.in_word = True
                self.quoted = self.quoted or token[0] == "\\"
        return end

    def quoted_token(self, m):
        """A token inside double quotes, or inside a here-document body, where only substitutions run."""
        group, end = m.lastindex, m.end()
        in_heredoc = self.state == HEREDOC
        if group == 3:
            self.push(SUBSTITUTION, end)
        elif group == 4:
            self.push(BACKTICK_COMMAND, end)
        elif in_heredoc:
            pass
        elif group == 1:
            self.parts.append(m.group(1))
        elif group == 2:
            self.state = CODE
        elif group == 5:
            self.parts.append(RUNTIME)
        else:
            token = m.group(6)
            if token != "\\\n":
                self.parts.append(token[1] if len(token) == 2 and token[1] in "$\x60\"\\" else token)
        return end

    def end_word(self):
        if not self.in_word:
            return
        value = "".join(self.parts)
        target, quoted = self.target, self.quoted
        self.parts, self.in_word, self.quoted, self.target = [], False, False, None
        if target is None:
            self.words.append(value)
        elif target == "<<<":
            self.stdin.append((value, False))
        elif target != ">":
            self.pending.append((self.stdin, value, target == "<<-", not quoted))

    def end_command(self, end):
        self.end_word()
        if self.words or self.stdin or self.redirected:
            self.commands.append(Command(self.words, self.text[self.start:end], self.stdin))
        self.words, self.stdin, self.target, self.redirected = [], [], None, False

    def push(self, kind, at):
        """Starts reading a command substitution or a backtick command, whose output fills part of the current word."""
        if len(self.frames) >= NESTING_LIMIT:
            raise TooDeep()
        if self.state != HEREDOC:
            self.parts.append(RUNTIME)
            self.in_word = True
        self.frames.append((kind, self.state, self.words, self.parts, self.in_word, self.quoted, self.target,
                            self.start, self.stdin, self.redirected, self.parens))
        self.words, self.parts, self.stdin = [], [], []
        self.in_word = self.quoted = self.redirected = False
        self.target, self.parens, self.start, self.state = None, 0, at, CODE

    def pop(self, end):
        self.end_command(end)
        (_, self.state, self.words, self.parts, self.in_word, self.quoted, self.target, self.start, self.stdin,
         self.redirected, self.parens) = self.frames.pop()

    def read_heredocs(self, pos):
        """Reads the bodies of the here-documents opened on the line that ended at pos; returns where the next line starts."""
        for stdin, delimiter, strip_tabs, expands in self.pending:
            end, after = self.heredoc_end(pos, delimiter, strip_tabs)
            stdin.append((self.text[pos:end], expands))
            pos = after
        self.pending = []
        return pos

    def heredoc_end(self, start, delimiter, strip_tabs):
        """Where the body that starts at start ends, and where the line after its delimiter starts. Each line that holds
        the delimiter but is not its line costs a step."""
        text, n = self.text, len(self.text)
        hit = text.find(delimiter, start)
        while hit >= 0:
            newline = text.rfind("\n", start, hit)
            line = start if newline < 0 else newline + 1
            after = hit + len(delimiter)
            indent = text[line:hit]
            if (not indent or (strip_tabs and not indent.strip("\t"))) and (after == n or text[after] == "\n"):
                return line, min(after + 1, n)
            self.steps -= 1
            if self.steps < 0:
                raise TooLong()
            newline = text.find("\n", hit)
            if newline < 0:
                break
            hit = text.find(delimiter, newline + 1)
        return n, n


def names_a_candidate(text):
    flat = text.replace("\\\n", "").replace("$'", "").replace('$"', "").translate(UNQUOTED_LOWER)
    return any(name in flat for name in CANDIDATES)


def skip_options(words, i, short, long):
    """The index of the first word from i on that is not an option, given the options that take a value."""
    while i < len(words):
        word = words[i]
        if word == "--":
            return i + 1
        if len(word) < 2 or word[0] != "-":
            return i
        i += 1
        if word.startswith("--"):
            i += word[2:] in long
            continue
        for k in range(1, len(word)):
            if word[k] in short:
                i += k == len(word) - 1
                break
    return i


def env_split(string):
    """The arguments env -S makes of string, as env(1) splits it.

    Blanks separate arguments outside quotes, and single and double quotes keep them. Backslash sequences stand for
    characters; outside quotes \\_ separates arguments and \\c ends the string, and inside single quotes only \\' and
    \\\\ count. An argument that starts with # ends the string, and ${VAR} is filled in at run time. Empty when env
    rejects the string and runs nothing.
    """
    words, word, quote, i = [], None, None, 0
    while i < len(string):
        c, i = string[i], i + 1
        code = string[i:i + 1] if c == "\\" else None
        if quote is None:
            if c in " \t" or code == "_":
                i += code is not None
                if word is not None:
                    words.append("".join(word))
                word = None
                continue
            if code == "c" or (c == "#" and word is None):
                break
        if word is None:
            word = []
        if quote == "'":
            if c == "'":
                quote = None
            elif code in ("'", "\\"):
                word.append(code)
                i += 1
            else:
                word.append(c)
        elif code is not None:
            i += 1
            if code == "_":
                word.append(" ")
            elif code in ENV_ESCAPES:
                word.append(ENV_ESCAPES[code])
            else:
                return []
        elif c == quote or (quote is None and c in "'\""):
            quote = None if c == quote else c
        elif c == "$" and string.startswith("{", i):
            end = string.find("}", i)
            if end < 0:
                return []
            word.append(RUNTIME)
            i = end + 1
        else:
            word.append(c)
    if quote is not None:
        return []
    if word is not None:
        words.append("".join(word))
    return words


def env_command(words, i, passed):
    """Skips env's options as it reads them, one by one or run together. The string given to -S is split as env splits
    it and read as env's own arguments in its place; each split counts as a word passed before the command's name.

    Returns the index of the first word past the options, the words, and the count of words passed.
    """
    while i < len(words) and words[i].startswith("-"):
        word = words[i]
        i += 1
        if word == "--":
            break
        if word.startswith("--"):
            name, given, value = word[2:].partition("=")
            if name != "split-string":
                continue
            option = "S"
        else:
            k = next((k for k in range(1, len(word)) if word[k] in ENV_VALUE_OPTIONS), None)
            if k is None:
                continue
            option, value, given = word[k], word[k + 1:], k + 1 < len(word)
        if not given:
            value, i = (words[i] if i < len(words) else ""), i + 1
        if option == "S":
            passed += 1
            if passed > PREFIX_LIMIT:
                raise TooLong()
            words, i = env_split(value) + words[i:], 0
    return i, words, passed


def resolve(words):
    """The name and arguments of the program a command runs, past keywords, assignments and wrappers.

    None when it runs nothing the guard can name: no words, a name filled in at run time, or command -v.
    """
    i = passed = 0
    while i < len(words):
        passed += 1
        if i > PREFIX_LIMIT or passed > PREFIX_LIMIT:
            raise TooLong()
        word = words[i]
        name = word.rsplit("/", 1)[-1].translate(ASCII_LOWER)
        if word in KEYWORDS or ASSIGNMENT.match(word):
            i += 1
        elif name == "env":
            i, words, passed = env_command(words, i + 1, passed)
        elif name in WRAPPERS:
            short, long = WRAPPERS[name]
            after = skip_options(words, i + 1, short, long)
            if name == "command" and any("v" in w or "V" in w for w in words[i + 1:after]):
                return None
            i = after
        elif RUNTIME in word:
            return None
        else:
            return name, words[i + 1:]
    return None


def shell_input(args, stdin):
    """What a shell started with these arguments runs as commands: its -c string, or what it reads on stdin. A shell
    left with -n (noexec) on only checks the syntax and runs nothing."""
    command_string = reads_stdin = noexec = False
    i = 0
    while i < len(args):
        word = args[i]
        if word in ("--", "-"):
            i += 1
            break
        if word in ("-o", "+o", "-O", "+O", "--rcfile", "--init-file"):
            if word in ("-o", "+o") and args[i + 1:i + 2] == ["noexec"]:
                noexec = word == "-o"
            i += 2
        elif len(word) > 1 and word[0] in "-+":
            if word[1] != "-":
                if word[0] == "-":
                    command_string = command_string or "c" in word
                    reads_stdin = reads_stdin or "s" in word
                if "n" in word:
                    noexec = word[0] == "-"
            i += 1
        else:
            break
    if noexec:
        return []
    if command_string:
        return args[i:i + 1]
    if i >= len(args) or reads_stdin:
        return [text for text, _ in stdin]
    return []


def denial(name, args, source):
    """Why the deny table stops this program with these arguments, or None."""
    if name not in DENIED_NAMES:
        return None
    words = [arg.translate(ASCII_LOWER) for arg in args]
    if name == "csrutil" and "disable" in words:
        return "disables System Integrity Protection"
    if name == "spctl" and ("--master-disable" in words or "--global-disable" in words):
        return "turns off Gatekeeper"
    if name == "fdesetup" and "disable" in words:
        return "turns off FileVault"
    if name == "profiles" and ("remove" in words or "-R" in args or "-D" in args):
        return "removes configuration profiles"
    if name == "launchctl" and LAUNCHCTL_STOPS.intersection(words) and names_an_agent(source):
        return AGENT_REASON
    if name in ("kill", "pkill", "killall") and names_an_agent(source):
        return AGENT_REASON
    if name == "falconctl" and ("unload" in words or "uninstall" in words):
        return "unloads the CrowdStrike Falcon sensor"
    if name == "jamf" and "removeframework" in words:
        return "removes the Jamf management framework"
    if name == "socketfilterfw" and ("--setglobalstate=off" in words or ("--setglobalstate", "off") in zip(words, words[1:])):
        return "turns off the application firewall"
    if name == "systemextensionsctl" and words[:1] == ["uninstall"]:
        return "uninstalls a system extension"
    return None


def names_an_agent(text):
    """Whether a run of letters and digits in text names a security or management agent."""
    return not AGENTS.isdisjoint(NOT_ALPHANUMERIC.split(text.translate(ASCII_LOWER)))


def verdict(text):
    """The reason to deny the command, or None to let it run."""
    jobs = [(text, CODE, 0)]
    steps = STEP_LIMIT
    try:
        while jobs:
            job, state, depth = jobs.pop()
            if not names_a_candidate(job):
                continue
            if depth > NESTING_LIMIT:
                return TOO_DEEP
            reader = Reader(job, state)
            steps = reader.read(steps)
            for command in reader.commands:
                resolved = resolve(command.words)
                name, args = resolved or (None, [])
                if name in SHELLS:
                    jobs += [(code, CODE, depth + 1) for code in shell_input(args, command.stdin)]
                else:
                    if name == "eval":
                        jobs.append((" ".join(args), CODE, depth + 1))
                    jobs += [(body, HEREDOC, depth + 1) for body, expands in command.stdin if expands]
                reason = name and denial(name, args, command.source)
                if reason:
                    return reason
    except TooLong:
        return TOO_LONG
    except TooDeep:
        return TOO_DEEP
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
