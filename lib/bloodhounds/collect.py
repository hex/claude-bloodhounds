"""Reads this Mac's state with read-only commands and returns the snapshot.

A collector that fails or times out leaves its section "unknown" (or None) and records an
error. It never reports a section it could not read as clean.
"""
import ctypes
import json
import os
import plistlib
import re
import signal
import subprocess
from xml.parsers.expat import ExpatError

from .feeds import CVE_ID, hides_characters
from .store import SCHEMA, format_time

ARD_FLAG = "/Library/Application Support/Apple/Remote Desktop/RemoteManagement.launchd"
SHARING_LABELS = (
    ("remote_login", "com.openssh.sshd"),
    ("screen_sharing", "com.apple.screensharing"),
    ("file_sharing", "com.apple.smbd"),
)
LAUNCHCTL_NO_SUCH_SERVICE = 113
LIBPROC = "/usr/lib/libproc.dylib"
PROC_PIDPATHINFO_MAXSIZE = 4096
APPLE_PREFIXES = ("/System/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/bin/", "/sbin/", "/Library/Apple/")

# First matching pattern wins; output that matches none leaves the setting "unknown".
POSTURE_PATTERNS = {
    "filevault": ((r"^FileVault is On\b", "on"), (r"^FileVault is Off\b", "off")),
    "sip": ((r"status: enabled\.$", "on"), (r"status: disabled\.$", "off")),
    "gatekeeper": ((r"^assessments enabled$", "on"), (r"^assessments disabled$", "off")),
    "firewall": ((r"\(State = [12]\)", "on"), (r"\(State = 0\)", "off")),
    "stealth": ((r"stealth mode is on\b|^Stealth mode enabled", "on"), (r"stealth mode is off\b|^Stealth mode disabled", "off")),
}

FORMULA_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9@._+/-]{0,127}$")
PACKAGE_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._+~:,-]{0,63}$")
VERSION_CHARS = "A-Z a-z 0-9 . _ + ~ : , -"
VULN_ID = re.compile(r"^[A-Z][A-Z0-9]*-[A-Za-z0-9._:-]{1,64}$")
ADVISORY_SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "MODERATE", "LOW", "UNKNOWN")
FIX_COMMIT = re.compile(r"^[0-9a-f]{40}$")
FIXED_VERSION = re.compile(r"^v?[0-9][0-9A-Za-z]*(?:[._+~-][0-9A-Za-z]+){0,15}$")
UNSAFE_NAME_CHARS = re.compile(r"[^A-Za-z0-9 ._+@()-]")
SUMMARY_LIMIT = 2000


class CommandError(Exception):
    """A command could not start or ran past its timeout."""


def default_sources(home):
    def tool(*argv, timeout=30):
        return {"argv": list(argv), "timeout": timeout}

    brew = next((p for p in ("/opt/homebrew/bin/brew", "/usr/local/bin/brew") if os.access(p, os.X_OK)), None)
    firewall = "/usr/libexec/ApplicationFirewall/socketfilterfw"
    return {
        "sw_vers": tool("/usr/bin/sw_vers"),
        "softwareupdate": tool("/usr/sbin/softwareupdate", "--list", timeout=180),
        "filevault": tool("/usr/bin/fdesetup", "status"),
        "sip": tool("/usr/bin/csrutil", "status"),
        "gatekeeper": tool("/usr/sbin/spctl", "--status"),
        "firewall": tool(firewall, "--getglobalstate"),
        "stealth": tool(firewall, "--getstealthmode"),
        "profiles": tool("/usr/bin/profiles", "status", "-type", "enrollment"),
        "systemextensionsctl": tool("/usr/bin/systemextensionsctl", "list"),
        "launchctl": tool("/bin/launchctl"),
        "lsof": tool("/usr/sbin/lsof", "-nP", "-iTCP", "-sTCP:LISTEN", "-F", "pcn", "+c", "0"),
        "brew": tool(brew, timeout=600) if brew else None,
        "app_dirs": ["/Applications", os.path.join(home, "Applications")],
        "ard_flag": ARD_FLAG,
    }


def run(source, *args):
    """Runs a command in its own process group; returns (exit code, stdout, stderr)."""
    argv = source["argv"] + list(args)
    env = dict(os.environ, HOMEBREW_NO_AUTO_UPDATE="1", HOMEBREW_NO_ENV_HINTS="1", HOMEBREW_NO_ANALYTICS="1")
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                start_new_session=True, env=env)
    except OSError as error:
        raise CommandError("{} could not start: {}".format(argv[0], error.strerror))
    try:
        out, err = proc.communicate(timeout=source["timeout"])
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        proc.communicate()
        raise CommandError("{} timed out after {} s".format(" ".join(argv), source["timeout"]))
    return proc.returncode, out.decode("utf-8", "replace"), err.decode("utf-8", "replace")


def tail(text, limit=300):
    text = text.strip()
    return text if len(text) <= limit else "..." + text[-limit:]


class Errors:
    def __init__(self):
        self.items = []

    def add(self, collector, message):
        self.items.append({"collector": collector, "message": message})


def output_of(sources, name, collector, errors, args=(), ok=(0,)):
    """Returns (stdout, stderr), or None after recording why the command gave no usable answer."""
    try:
        code, out, err = run(sources[name], *args)
    except CommandError as error:
        errors.add(collector, str(error))
        return None
    if code not in ok:
        errors.add(collector, "{} exited {}: {}".format(name, code, tail(err or out)))
        return None
    return out, err


def collect_os(sources, errors):
    result = {"product_version": None, "build": None, "arch": os.uname().machine}
    answer = output_of(sources, "sw_vers", "os", errors)
    if answer is None:
        return result
    fields = dict(re.findall(r"^(\w+):\s*(\S.*?)\s*$", answer[0], re.M))
    if "ProductVersion" not in fields or "BuildVersion" not in fields:
        errors.add("os", "sw_vers printed no ProductVersion or BuildVersion: " + tail(answer[0]))
        return result
    result["product_version"] = fields["ProductVersion"]
    result["build"] = fields["BuildVersion"]
    return result


def collect_pending_updates(sources, errors):
    """The list softwareupdate offers; None unless the output is one of the two shapes it prints."""
    answer = output_of(sources, "softwareupdate", "pending_updates", errors)
    if answer is None:
        return None
    text = answer[0] + "\n" + answer[1]
    labels = re.findall(r"^\* Label: (.+?)\s*$", text, re.M)
    if not labels:
        if "No new software available" in text:
            return []
        errors.add("pending_updates", "softwareupdate printed neither updates nor 'No new software available': " + tail(text))
        return None
    updates = []
    for block in re.split(r"^\* Label: ", text, flags=re.M)[1:]:
        label = block.splitlines()[0].strip()
        title = re.search(r"Title: (.*?), Version: ", block)
        version = re.search(r"Version: (.*?), ", block)
        if title is None or version is None:
            errors.add("pending_updates", "softwareupdate listed {} without a Title and Version".format(label))
            return None
        if hides_characters(label + title.group(1) + version.group(1)):
            errors.add("pending_updates",
                       "softwareupdate listed an update whose label, title or version holds a control or invisible character")
            return None
        updates.append({
            "label": label,
            "title": title.group(1),
            "version": version.group(1),
            "restart": "Action: restart" in block,
            "recommended": "Recommended: YES" in block,
        })
    return updates


def collect_posture(sources, errors):
    posture = {}
    for setting, patterns in POSTURE_PATTERNS.items():
        posture[setting] = "unknown"
        collector = "posture." + setting
        try:
            code, out, err = run(sources[setting])
        except CommandError as error:
            errors.add(collector, str(error))
            continue
        text = (out + "\n" + err).strip()
        value = next((value for pattern, value in patterns if re.search(pattern, text, re.M)), None)
        # spctl --status exits 1 when Gatekeeper is off.
        if code != 0 and not (setting == "gatekeeper" and code == 1 and value == "off"):
            errors.add(collector, "{} exited {}: {}".format(setting, code, tail(err or out)))
        elif value is None:
            errors.add(collector, "unrecognized output: " + tail(text))
        else:
            posture[setting] = value
    return posture


def collect_management(sources, errors):
    management = {"mdm_enrolled": None, "system_extensions": None}
    answer = output_of(sources, "profiles", "management.mdm_enrolled", errors)
    if answer is not None:
        match = re.search(r"^MDM enrollment: (Yes|No)\b", answer[0], re.M)
        if match:
            management["mdm_enrolled"] = match.group(1) == "Yes"
        else:
            errors.add("management.mdm_enrolled", "profiles printed no 'MDM enrollment:' line: " + tail(answer[0]))
    answer = output_of(sources, "systemextensionsctl", "management.system_extensions", errors)
    if answer is not None:
        names, hidden = [], 0
        for line in answer[0].splitlines():
            fields = line.split("\t")
            # Extension rows start with "*" or an empty "enabled" column; the column header starts with "enabled".
            if len(fields) < 6 or fields[0] not in ("*", "") or fields[4] in names:
                continue
            if hides_characters(fields[4]):
                hidden += 1
            else:
                names.append(fields[4])
        if hidden:
            errors.add("management.system_extensions", "skipped {} whose name holds a control or invisible character".format(
                "1 system extension" if hidden == 1 else "{} system extensions".format(hidden)))
        management["system_extensions"] = names
    return management


def collect_sharing(sources, errors):
    """A launchd sharing service is on exactly when it is loaded: launchctl print exits 0, or 113 when it is not."""
    sharing = {}
    for key, label in SHARING_LABELS:
        collector = "sharing." + key
        try:
            code, out, err = run(sources["launchctl"], "print", "system/" + label)
        except CommandError as error:
            errors.add(collector, str(error))
            sharing[key] = "unknown"
            continue
        if code == 0:
            sharing[key] = "on"
        elif code == LAUNCHCTL_NO_SUCH_SERVICE:
            sharing[key] = "off"
        else:
            errors.add(collector, "launchctl print system/{} exited {}: {}".format(label, code, tail(err or out)))
            sharing[key] = "unknown"
    # The Remote Management agent is loaded in every login session; launchd keeps it alive only while this file exists.
    try:
        os.stat(sources["ard_flag"])
        sharing["remote_management"] = "on"
    except FileNotFoundError:
        sharing["remote_management"] = "off"
    except OSError as error:
        errors.add("sharing.remote_management", "cannot read {}: {}".format(sources["ard_flag"], error.strerror))
        sharing["remote_management"] = "unknown"
    return sharing


def address_scope(address):
    if address in ("*", "0.0.0.0", "[::]"):
        return "any"
    if address.startswith("127.") or address in ("[::1]", "localhost") or address.startswith("[::ffff:127."):
        return "loopback"
    return "specific"


def safe_name(text):
    return UNSAFE_NAME_CHARS.sub("_", text)[:64]


def collect_listeners(sources, errors):
    try:
        code, out, err = run(sources["lsof"])
    except CommandError as error:
        errors.add("listeners", str(error))
        return None
    # lsof exits 1 with no output at all when nothing listens; output on stderr means it failed.
    if code != 0 and not (code == 1 and not out.strip() and not err.strip()):
        errors.add("listeners", "lsof exited {}: {}".format(code, tail(err or out)))
        return None
    rows, pid, process = {}, None, None
    for line in out.splitlines():
        field, value = line[:1], line[1:]
        if field == "p":
            pid, process = int(value), None
        elif field == "c":
            process = safe_name(value)
        elif field == "n" and pid is not None and process is not None:
            address, _, port = value.rpartition(":")
            if not port.isdigit():
                continue
            key = (int(port), address, process)
            rows.setdefault(key, {"port": int(port), "address": address, "scope": address_scope(address),
                                  "process": process, "pids": set()})["pids"].add(pid)
    paths = executable_paths(sorted({p for row in rows.values() for p in row["pids"]}), errors)
    listeners = []
    for key in sorted(rows):
        row = rows.pop(key)
        origins = {paths.get(p) for p in row.pop("pids")}
        if None in origins:
            row["apple"] = None
        else:
            row["apple"] = all(path.startswith(APPLE_PREFIXES) for path in origins)
        listeners.append(row)
    return listeners


def executable_paths(pids, errors):
    """Each process's executable as the kernel reports it, not the argv[0] it chose. A pid that has exited is left out."""
    if not pids:
        return {}
    try:
        libproc = ctypes.CDLL(LIBPROC)
    except OSError as error:
        errors.add("listeners", "cannot load {}: {}".format(LIBPROC, error))
        return {}
    libproc.proc_pidpath.argtypes = (ctypes.c_int, ctypes.c_void_p, ctypes.c_uint32)
    libproc.proc_pidpath.restype = ctypes.c_int
    buffer = ctypes.create_string_buffer(PROC_PIDPATHINFO_MAXSIZE)
    paths = {}
    for pid in pids:
        if libproc.proc_pidpath(pid, buffer, PROC_PIDPATHINFO_MAXSIZE) > 0:
            paths[pid] = os.fsdecode(buffer.value)
    return paths


def read_bundle(bundle):
    """The bundle's Info.plist as a dict, or None when it has none."""
    for relative in ("Contents/Info.plist", "WrappedBundle/Info.plist"):
        try:
            with open(os.path.join(bundle, relative), "rb") as handle:
                info = plistlib.load(handle)
        except FileNotFoundError:
            continue
        if not isinstance(info, dict):
            raise ValueError("{} holds a {}, not a dictionary".format(relative, type(info).__name__))
        return info
    return None


def collect_apps(sources, errors):
    apps, unreadable, hidden = [], [], 0
    for root in sources["app_dirs"]:
        try:
            names = sorted(os.listdir(root))
        except FileNotFoundError:
            continue
        except OSError as error:
            errors.add("apps", "cannot list {}: {}".format(root, error.strerror))
            continue
        for name in names:
            path = os.path.join(root, name)
            if name.endswith(".app"):
                bundles = [path]
            elif not name.startswith(".") and os.path.isdir(path):
                try:
                    bundles = [os.path.join(path, n) for n in sorted(os.listdir(path)) if n.endswith(".app")]
                except OSError:
                    continue
            else:
                continue
            for bundle in bundles:
                if hides_characters(os.path.relpath(bundle, root)):
                    hidden += 1
                    continue
                try:
                    info = read_bundle(bundle)
                except (OSError, plistlib.InvalidFileException, ValueError, ExpatError):
                    unreadable.append(os.path.basename(bundle))
                    continue
                if info is None:
                    continue
                version = info.get("CFBundleShortVersionString") or info.get("CFBundleVersion")
                app = {
                    "bundle_id": str(info.get("CFBundleIdentifier") or ""),
                    "name": os.path.basename(bundle)[:-4],
                    "version": str(version) if version is not None else None,
                    "path": bundle,
                }
                if hides_characters(app["bundle_id"] + (app["version"] or "")):
                    hidden += 1
                    continue
                apps.append(app)
    if unreadable:
        errors.add("apps", "unreadable Info.plist in: " + ", ".join(unreadable[:20]))
    if hidden:
        errors.add("apps", "skipped {} whose folder name, bundle id or version holds a control or invisible character".format(
            "1 app" if hidden == 1 else "{} apps".format(hidden)))
    return apps


def collect_brew(sources, errors):
    if sources["brew"] is None:
        return {"present": False, "installed": None, "outdated": None, "vulns": None}
    return {
        "present": True,
        "installed": brew_installed(sources, errors),
        "outdated": brew_outdated(sources, errors),
        "vulns": brew_vulns(sources, errors),
    }


def valid_formula(name, collector, errors):
    if isinstance(name, str) and FORMULA_NAME.match(name):
        return True
    errors.add(collector, "skipped a package name with characters outside A-Z a-z 0-9 @ . _ + / -")
    return False


def brew_installed(sources, errors):
    """Formulae and casks with versions. brew lists no cask at all when one has left its tap; then the formulae stay."""
    installed = []
    for kind in ("formula", "cask"):
        answer = output_of(sources, "brew", "brew.installed", errors, args=("list", "--" + kind, "--versions"))
        if answer is None:
            if kind == "formula":
                return None
            continue
        for line in answer[0].splitlines():
            parts = line.split()
            if parts and valid_formula(parts[0], "brew.installed", errors):
                version = parts[-1] if len(parts) > 1 else None
                if version is not None and not PACKAGE_VERSION.match(version):
                    errors.add("brew.installed", "read the version of {} as unknown: it holds characters outside {}".format(parts[0], VERSION_CHARS))
                    version = None
                installed.append({"name": parts[0], "version": version, "cask": kind == "cask"})
    return installed


def brew_outdated(sources, errors):
    answer = output_of(sources, "brew", "brew.outdated", errors, args=("outdated", "--json=v2", "--greedy"))
    if answer is None:
        return None
    try:
        doc = json_object(answer[0])
        outdated = []
        for kind in ("formulae", "casks"):
            for item in doc[kind]:
                if not valid_formula(item["name"], "brew.outdated", errors):
                    continue
                pinned = item["pinned"]
                if not isinstance(pinned, bool):
                    raise TypeError("pinned of {} is {!r}, not true or false".format(item["name"], pinned))
                versions = item["installed_versions"] + [item["current_version"]]
                if not all(isinstance(v, str) and PACKAGE_VERSION.match(v) for v in versions):
                    errors.add("brew.outdated", "skipped {}: a version holds characters outside {}".format(item["name"], VERSION_CHARS))
                    continue
                outdated.append({"name": item["name"], "installed": ", ".join(item["installed_versions"]),
                                 "current": item["current_version"], "cask": kind == "casks", "pinned": pinned})
    except (ValueError, KeyError, TypeError) as error:
        errors.add("brew.outdated", "brew outdated printed unexpected JSON: {}".format(error))
        return None
    return outdated


def json_object(text):
    doc = json.loads(text)
    if not isinstance(doc, dict):
        raise ValueError("top level is {}, not an object".format(type(doc).__name__))
    return doc


def brew_vulns(sources, errors):
    """brew vulns exits 1 when it finds something; its stdout JSON is the answer whatever the exit code."""
    try:
        code, out, err = run(sources["brew"], "vulns", "--json")
    except CommandError as error:
        errors.add("brew.vulns", str(error))
        return None
    try:
        doc = json_object(out)
    except ValueError:
        errors.add("brew.vulns", "brew vulns exited {} without JSON on stdout: {}".format(code, tail(err or out)))
        return None
    try:
        return parse_vulns(doc, errors)
    except (KeyError, TypeError, ValueError) as error:
        errors.add("brew.vulns", "brew vulns printed unexpected JSON: {!r}".format(error))
        return None


def advisory_severity(raw, errors):
    severity = raw.get("severity") or "UNKNOWN"
    if isinstance(severity, str) and severity.upper() in ADVISORY_SEVERITIES:
        return severity.upper()
    errors.add("brew.vulns", "read the severity of {} as UNKNOWN: it is not CRITICAL, HIGH, MEDIUM, MODERATE or LOW".format(raw["id"]))
    return "UNKNOWN"


def advisory_fixes(raw, errors):
    """Fixed versions and upstream fix commits. fix_published stays true when OSV lists a fix this drops."""
    listed = raw.get("fixed_versions") or []
    versions = [v for v in listed if isinstance(v, str) and not FIX_COMMIT.match(v) and FIXED_VERSION.match(v)]
    commits = [v for v in listed if isinstance(v, str) and FIX_COMMIT.match(v)]
    dropped = len(listed) - len(versions) - len(commits)
    if dropped:
        errors.add("brew.vulns", "dropped {} fixed version{} of {} that {} neither a version nor a 40-hex commit".format(
            dropped, "" if dropped == 1 else "s", raw["id"], "is" if dropped == 1 else "are"))
    return {"fixed_versions": versions, "fix_commits": commits, "fix_published": bool(listed)}


def parse_vulns(doc, errors):
    findings = []
    for item in doc["findings"]:
        if not valid_formula(item["formula"], "brew.vulns", errors):
            continue
        vulns = []
        for raw in item["vulnerabilities"]:
            if not (isinstance(raw["id"], str) and VULN_ID.match(raw["id"])):
                errors.add("brew.vulns", "skipped an advisory id that is not PREFIX-id in A-Z a-z 0-9 . _ : -")
                continue
            ids = [raw["id"]] + [a for a in raw.get("aliases") or [] if isinstance(a, str)]
            summary = str(raw.get("summary") or "").strip()[:SUMMARY_LIMIT]
            if hides_characters(summary):
                errors.add("brew.vulns", "dropped the summary of {}: it holds a control or invisible character".format(raw["id"]))
                summary = ""
            vulns.append(dict(
                advisory_fixes(raw, errors),
                id=raw["id"],
                severity=advisory_severity(raw, errors),
                summary=summary,
                cves=sorted({i for i in ids if CVE_ID.match(i)}),
            ))
        version = item["version"]
        if not (isinstance(version, str) and PACKAGE_VERSION.match(version)):
            errors.add("brew.vulns", "read the version of {} as unknown: it holds characters outside {}".format(item["formula"], VERSION_CHARS))
            version = "unknown"
        findings.append({"formula": item["formula"], "version": version, "vulnerabilities": vulns})
    unscanned, stale = doc["unscanned_formulae"], doc["outdated_without_sbom"]
    if not isinstance(unscanned, dict) or not isinstance(doc["skipped_formulae"], list) or not isinstance(stale, list):
        raise ValueError("skipped_formulae and outdated_without_sbom must be lists and unscanned_formulae an object")
    reasons = {}
    for name, reason in sorted(unscanned.items()):
        if not valid_formula(name, "brew.vulns", errors):
            continue
        reasons[name] = str(reason)[:200]
        if hides_characters(reasons[name]):
            errors.add("brew.vulns", "read the reason brew vulns gave for {} as unknown: it holds a control or invisible "
                                     "character".format(name))
            reasons[name] = "unknown"
    return {
        "complete": bool(doc["complete"]),
        "checked": int(doc["checked"]),
        "findings": findings,
        "skipped": sorted(s for s in doc["skipped_formulae"] if valid_formula(s, "brew.vulns", errors)),
        "unscanned": reasons,
        "outdated_without_sbom": sorted(s for s in stale if valid_formula(s, "brew.vulns", errors)),
    }


def take_snapshot(sources, now):
    errors = Errors()
    snapshot = {
        "schema": SCHEMA,
        "taken_at": format_time(now),
        "os": collect_os(sources, errors),
        "pending_updates": collect_pending_updates(sources, errors),
        "posture": collect_posture(sources, errors),
        "management": collect_management(sources, errors),
        "sharing": collect_sharing(sources, errors),
        "listeners": collect_listeners(sources, errors),
        "apps": collect_apps(sources, errors),
        "brew": collect_brew(sources, errors),
    }
    snapshot["errors"] = errors.items
    return snapshot
