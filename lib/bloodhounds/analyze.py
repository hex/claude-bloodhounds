"""Turns a snapshot and the feeds into findings, compares them with the last scan, and studies new KEV entries and the
Zero Wire briefings.

Every function here is pure: the scan passes in what it read and writes what comes back.
"""
import re
from datetime import timedelta

from .store import SCHEMA, format_time, parse_time

SEVERITIES = ("critical", "high", "medium", "low", "info")
FIRST_RUN_KEV_DAYS = 7
MATCHES_PER_ENTRY = 10
# A KEV vendor or product word names something on this Mac only when it has 4 letters or more and is not one of these.
GENERIC_WORDS = frozenset((
    "core", "server", "client", "app", "apps", "application", "applications", "web", "framework", "system", "systems",
    "platform", "service", "services", "suite", "series", "manager", "management", "tool", "tools", "library",
    "project", "product", "products", "multiple", "software", "plugin", "module", "edition", "enterprise", "desktop",
    "mobile", "cloud", "network", "data", "center", "open", "source", "utility", "utilities", "component",
    "components", "engine", "runtime", "agent", "http", "https", "internet",
))
DISTINCTIVE_LENGTH = 4
# A Zero Wire tag word names something on this Mac only when it has 3 letters or more (PHP, SSH) and is neither in
# GENERIC_WORDS nor one of these, which name a kind of flaw or a role rather than a product.
TAG_WORD_LENGTH = 3
FLAW_WORDS = frozenset((
    "memory", "corruption", "injection", "sql", "rce", "remote", "code", "execution", "command", "bypass",
    "authentication", "privilege", "escalation", "deserialization", "use", "after", "free", "race", "condition",
    "overflow", "denial", "dos", "xss", "csrf", "ssrf", "traversal", "path", "compression", "session", "cache",
    "gateway", "appliance", "proxy", "reverse", "vpn", "api", "rest", "cms", "kernel", "certificate", "certificates",
    "zero", "day",
))
# An Apple entry whose product names one of these concerns software every Mac has. Multiple Products is Apple's name
# for an entry that spans its systems.
APPLE_MAC_PRODUCTS = ("macos", "os x", "safari", "webkit", "xcode", "multiple products")
APPLE_MATCH = "macOS, Safari, WebKit or Xcode (compare with this Mac's macOS version, its apps and pending updates)"

# brew vulns severity of an advisory that has a fixed version. Without a fix it is low; in KEV it is critical.
SEVERITY_WITH_FIX = {"CRITICAL": "high", "HIGH": "high", "MEDIUM": "medium", "MODERATE": "medium", "LOW": "low"}
UNRATED_WITH_FIX = "medium"

POSTURE_FINDINGS = (
    ("filevault", "critical", "FileVault is off",
     "Turn on FileVault in System Settings > Privacy & Security > FileVault."),
    ("sip", "critical", "System Integrity Protection is off",
     "Start up in macOS Recovery, run `csrutil enable` in its Terminal, then restart."),
    ("gatekeeper", "critical", "Gatekeeper is off",
     "Run `sudo spctl --global-enable` yourself in Terminal."),
    ("firewall", "medium", "The application firewall is off",
     "Turn on the firewall in System Settings > Network > Firewall."),
)
SHARING_NAMES = (
    ("remote_login", "Remote Login (ssh)"),
    ("screen_sharing", "Screen Sharing"),
    ("remote_management", "Remote Management"),
    ("file_sharing", "File Sharing (SMB)"),
)


def finding(fingerprint, kind, source, severity, title, evidence, fix, cves=(), kev=False, epss=None, advisory=None,
            formula=None):
    return {"fingerprint": fingerprint, "kind": kind, "source": source, "severity": severity, "title": title,
            "evidence": evidence, "fix": fix, "cves": list(cves), "kev": kev, "epss": epss, "advisory": advisory,
            "formula": formula, "carried_from": None, "zero_wire": []}


def firewall_open(snapshot):
    """An unknown firewall counts as off: a check that failed never lowers a severity."""
    return snapshot["posture"]["firewall"] != "on"


def firewall_words(snapshot):
    return "the firewall state is unknown" if snapshot["posture"]["firewall"] == "unknown" else "the firewall is " + snapshot["posture"]["firewall"]


def os_update_findings(snapshot):
    found = []
    for update in snapshot["pending_updates"] or []:
        is_macos = update["title"].startswith("macOS")
        evidence = "softwareupdate lists {}{}.".format(update["label"], ", which needs a restart" if update["restart"] else "")
        found.append(finding(
            "os-update:" + update["title"], "os-update", "pending_updates", "high" if is_macos else "medium",
            "{} is available".format(update["title"]), evidence,
            "Install it from System Settings > General > Software Update.",
        ))
    return found


def posture_findings(snapshot):
    return [
        finding("posture:{}:off".format(key), "posture", "posture." + key, severity, title,
                "{} reports it off.".format(key), fix)
        for key, severity, title, fix in POSTURE_FINDINGS
        if snapshot["posture"][key] == "off"
    ]


def sharing_findings(snapshot):
    severity = "high" if firewall_open(snapshot) else "medium"
    return [
        finding("sharing:" + key, "sharing", "sharing." + key, severity, "{} is on".format(name),
                "{} is on and {}.".format(name, firewall_words(snapshot)),
                "Turn it off in System Settings > General > Sharing if you do not use it.")
        for key, name in SHARING_NAMES
        if snapshot["sharing"][key] == "on"
    ]


def listener_findings(snapshot):
    if not firewall_open(snapshot):
        return []
    found = []
    for listener in snapshot["listeners"] or []:
        if listener["scope"] != "any" or listener["apple"] is True:
            continue
        origin = "" if listener["apple"] is False else " (its executable could not be read)"
        found.append(finding(
            "listener:any:{}:{}".format(listener["port"], listener["process"]), "listener", "listeners", "medium",
            "{} accepts connections on port {} from any network".format(listener["process"], listener["port"]),
            "{}{} listens on {}:{} and {}.".format(listener["process"], origin, listener["address"], listener["port"],
                                                    firewall_words(snapshot)),
            "Quit {} or make it listen on 127.0.0.1 only, or turn on the firewall.".format(listener["process"]),
        ))
    return found


def brew_findings(snapshot, kev_ids, scores):
    brew = snapshot["brew"]
    if not brew["present"]:
        return []
    found = []
    vulns = brew["vulns"]
    if vulns is not None:
        stale = vulns["outdated_without_sbom"]
        for item in vulns["findings"]:
            checked_at = CHECKED_AT_CURRENT if item["formula"] in stale else CHECKED_AT_INSTALLED
            for vuln in item["vulnerabilities"]:
                advice = upgrade_advice(brew["outdated"], item["formula"], item["version"], vuln["fixed_versions"],
                                        checked_at)
                found.append(brew_vuln_finding(item, vuln, advice, kev_ids, scores))
        if not vulns["complete"] or vulns["skipped"] or vulns["unscanned"] or stale:
            names = (["{} (skipped)".format(n) for n in vulns["skipped"]]
                     + ["{} ({})".format(k, v) for k, v in vulns["unscanned"].items()]
                     + ["{} (installed version unknown)".format(n) for n in stale])
            found.append(finding(
                "coverage:brew-vulns-incomplete", "coverage", "coverage", "info",
                "brew vulns did not check every formula",
                "complete={}; {} not checked: {}.".format(
                    "true" if vulns["complete"] else "false", len(names), ", ".join(names) or "none listed"),
                "Formulae from untrusted taps are skipped until you run `brew trust` on them; the others lack data. "
                "brew vulns checks an outdated formula whose installed version it cannot tell against Homebrew's "
                "current version; upgrade it for an exact check.",
            ))
    outdated = brew["outdated"] or []
    if outdated:
        formulae = [o["name"] + (" (pinned)" if o["pinned"] else "") for o in outdated if not o["cask"]]
        casks = [o["name"] + (" (pinned)" if o["pinned"] else "") for o in outdated if o["cask"]]
        found.append(finding(
            "brew-outdated", "brew-outdated", "brew.outdated", "info",
            "{} Homebrew formulae and {} casks are outdated".format(len(formulae), len(casks)),
            "Formulae: {}. Casks: {}.".format(", ".join(formulae) or "none", ", ".join(casks) or "none"),
            "Upgrade formulae by name with `brew upgrade <name>`; upgrade casks yourself with `brew upgrade --cask <name>`.",
        ))
    return found


# How far upgrading a formula to Homebrew's newer version goes for one of its advisories, by the key a finding
# stores in formula.upgrade. The report, the session-start note and the brief skill all use these words.
UPGRADE_LABELS = {
    "reaches-fix": "fixed by the upgrade",
    "short-of-fix": "not fixed by the upgrade",
    "fix-unverified": "fix unverified",
}
# Which version brew vulns checked an advisory against: the installed one, or Homebrew's current one because it could
# not tell the installed one (outdated_without_sbom). A carried advisory was not rechecked this run.
CHECKED_AT_INSTALLED, CHECKED_AT_CURRENT, NOT_RECHECKED = "installed", "current", "not rechecked"
PLAIN_VERSION = re.compile(r"v?(\d+(?:\.\d+)*)(?:_\d+)?$")


def version_key(text):
    """A plain dotted version as numbers for comparing, without a leading v, Homebrew's _N revision or trailing zeros.
    None for any other form, such as a pre-release."""
    match = PLAIN_VERSION.match(text)
    if match is None:
        return None
    parts = [int(p) for p in match.group(1).split(".")]
    while len(parts) > 1 and parts[-1] == 0:
        parts.pop()
    return tuple(parts)


def upgrade_reach(installed, target, fixed_versions):
    """The UPGRADE_LABELS key for upgrading from installed to target, for an advisory fixed in fixed_versions.

    A fixed version at or below the installed one belongs to another release line, since brew vulns still finds the
    installed version affected. The upgrade reaches the fix when the target is at or past every other fixed version,
    and falls short when it is below all of them. Anything else is unverified: no fixed version, only fix commits, a
    version that does not compare, or a target between the fixes of several release lines.
    """
    target_key = version_key(target)
    keys = [version_key(v) for v in fixed_versions]
    if target_key is None or not keys or None in keys:
        return "fix-unverified"
    installed_key = version_key(installed)
    above = keys if installed_key is None else [k for k in keys if k > installed_key]
    if above and target_key >= max(above):
        return "reaches-fix"
    if above and target_key < min(above):
        return "short-of-fix"
    return "fix-unverified"


def upgrade_counts(group):
    """How many of a formula's advisories each upgrade label covers, as "2 fixed by the upgrade, 1 fix unverified"."""
    return ", ".join("{} {}".format(n, label) for key, label in UPGRADE_LABELS.items()
                     for n in [sum(1 for f in group if f["formula"]["upgrade"] == key)] if n)


def upgrade_advice(outdated, name, installed, fixed_versions, checked_at):
    """The fix for one advisory of a vulnerable formula, the version `brew upgrade` would bring or None, and the
    upgrade's UPGRADE_LABELS key or None.

    Only a formula in `brew outdated` gets an upgrade: upgrading a current one changes nothing, and `brew upgrade`
    leaves a pinned one as it is. brew vulns and brew outdated both name a formula from a tap in full (user/tap/name),
    so the names match exactly. An advisory brew vulns found at Homebrew's current version (CHECKED_AT_CURRENT)
    affects the upgrade target itself, so the upgrade falls short of its fix whatever the fixed versions say. A carried
    advisory of a formula that is not outdated now may have been fixed by an upgrade since, so it asks for a recheck.
    """
    if outdated is None:
        return ("Homebrew's list of outdated formulae could not be read: run `brew outdated {}` "
                "to see whether it has a newer version.".format(name), None, None)
    entry = next((o for o in outdated if not o["cask"] and o["name"] == name), None)
    if entry is None and checked_at == NOT_RECHECKED:
        return ("Carried from an earlier scan; {0} is not outdated now, so recheck this advisory once brew vulns "
                "checks {0} again.".format(name), None, None)
    if entry is None:
        return "Homebrew has no newer version of {} yet. Remove it if you do not need it.".format(name), None, None
    if entry["pinned"]:
        return ("{0} is pinned at {1}, so brew upgrade leaves it; Homebrew has {2}. Run `brew unpin {0}` yourself "
                "if you mean to upgrade it.".format(name, entry["installed"], entry["current"]), None, None)
    if checked_at == CHECKED_AT_CURRENT:
        upgrade = "short-of-fix"
    else:
        upgrade = upgrade_reach(installed, entry["current"], fixed_versions)
    return ("brew upgrade {} ({} to {}): {}".format(name, entry["installed"], entry["current"], UPGRADE_LABELS[upgrade]),
            entry["current"], upgrade)


def fix_words(vuln):
    fixes = vuln["fixed_versions"] + ["upstream fix commit " + c[:12] for c in vuln["fix_commits"]]
    if fixes:
        return "fixed in " + ", ".join(fixes)
    if vuln["fix_published"]:
        return "a fix is published, in a form this report does not show"
    return "no fixed version is published"


def brew_vuln_finding(item, vuln, advice, kev_ids, scores):
    in_kev = any(c in kev_ids for c in vuln["cves"])
    known = [scores[c] for c in vuln["cves"] if c in scores]
    fixed = vuln["fix_published"]
    if in_kev:
        severity = "critical"
    elif fixed:
        severity = SEVERITY_WITH_FIX.get(vuln["severity"], UNRATED_WITH_FIX)
    else:
        severity = "low"
    evidence = "brew vulns rates it {}; {}.".format(vuln["severity"], fix_words(vuln))
    if in_kev:
        evidence += " CISA lists it as exploited in the wild (KEV)."
    fix, upgrade_to, upgrade = advice
    return finding(
        "brew-vuln:{}:{}".format(item["formula"], vuln["id"]), "brew-vuln", "brew.vulns", severity,
        "{} {}: {}".format(item["formula"], item["version"], vuln["id"]), evidence, fix,
        cves=vuln["cves"], kev=in_kev, epss=max(known) if known else None, advisory=vuln["summary"] or None,
        formula={"name": item["formula"], "version": item["version"], "fixed_versions": vuln["fixed_versions"],
                 "upgrade_to": upgrade_to, "upgrade": upgrade},
    )


def coverage_findings(snapshot, kev):
    messages = {}
    for error in snapshot["errors"]:
        messages.setdefault(error["collector"], []).append(error["message"])
    found = [
        finding("coverage:collector:" + collector, "coverage", "coverage", "info",
                "Could not check {}".format(collector), " ".join(texts),
                "Rerun the scan. Until it succeeds, this part of the report is unknown, not clean.")
        for collector, texts in sorted(messages.items())
    ]
    if kev["status"] == "unavailable":
        found.append(finding(
            "coverage:kev-unavailable", "coverage", "coverage", "info", "The KEV catalog is unavailable",
            "No usable cached catalog and the fetch failed: {}".format(kev["error"]),
            "Rerun the scan with network access. Until then no finding can be marked as exploited in the wild.",
        ))
    return found


def unknown_sources(snapshot):
    """The parts of the snapshot this scan could not read; their earlier findings carry forward."""
    unknown = set()
    if snapshot["pending_updates"] is None:
        unknown.add("pending_updates")
    for section in ("posture", "sharing"):
        unknown.update("{}.{}".format(section, k) for k, v in snapshot[section].items() if v == "unknown")
    if snapshot["listeners"] is None:
        unknown.add("listeners")
    brew = snapshot["brew"]
    if brew["present"]:
        unknown.update("brew." + part for part in ("vulns", "outdated") if brew[part] is None)
    return unknown


def unchecked_formulae(snapshot):
    """Whether brew vulns left a formula unchecked this run, by the formula's full name; their advisories carry forward.

    It skipped the formula, checked it against Homebrew's current version because the installed one is unknown
    (outdated_without_sbom), or did not scan it. The first two lists name a formula in full; unscanned_formulae is keyed
    by the short name.
    """
    vulns = snapshot["brew"]["vulns"] if snapshot["brew"]["present"] else None
    if vulns is None:
        return lambda name: False
    in_full = set(vulns["skipped"]) | set(vulns["outdated_without_sbom"])
    return lambda name: name in in_full or name.rsplit("/", 1)[-1] in vulns["unscanned"]


def not_rechecked(old, unknown, unchecked):
    return old["source"] in unknown or (old["kind"] == "brew-vuln" and unchecked(old["formula"]["name"]))


def worst(a, b):
    return a if SEVERITIES.index(a["severity"]) <= SEVERITIES.index(b["severity"]) else b


def build_findings(snapshot, kev, scores, previous):
    # A left-out entry's id and date passed their checks; only its text is withheld, so its CVE still counts as in KEV.
    kev_ids = ({e["cveID"] for e in kev["catalog"]["entries"]} | set(kev["catalog"]["left_out"])) if kev["catalog"] else set()
    found = {}
    for item in (os_update_findings(snapshot) + posture_findings(snapshot) + sharing_findings(snapshot)
                 + listener_findings(snapshot) + brew_findings(snapshot, kev_ids, scores)
                 + coverage_findings(snapshot, kev)):
        held = found.get(item["fingerprint"])
        found[item["fingerprint"]] = item if held is None else worst(held, item)
    if previous is not None:
        unknown, unchecked = unknown_sources(snapshot), unchecked_formulae(snapshot)
        for old in previous["findings"]:
            if not_rechecked(old, unknown, unchecked) and old["fingerprint"] not in found:
                carried = dict(old)
                carried["carried_from"] = old["carried_from"] or previous["snapshot_taken_at"]
                if old["kind"] == "brew-vuln":
                    # The upgrade on offer is the one Homebrew has now, not the one it had at the last scan.
                    carried["fix"], upgrade_to, upgrade = upgrade_advice(
                        snapshot["brew"]["outdated"], old["formula"]["name"], old["formula"]["version"],
                        old["formula"]["fixed_versions"], NOT_RECHECKED)
                    carried["formula"] = dict(old["formula"], upgrade_to=upgrade_to, upgrade=upgrade)
                found[old["fingerprint"]] = carried
    return list(found.values())


def mark_status(found, previous, suppressions, now):
    """new, unchanged or suppressed. A suppression hides a finding until it expires; then it is new again."""
    before = {f["fingerprint"]: f for f in previous["findings"]} if previous else {}
    for item in found:
        rule = suppressions.get(item["fingerprint"])
        active = rule is not None and parse_time(rule["until"]) > now
        item["suppressed"] = rule if active else None
        if active:
            item["status"] = "suppressed"
        elif item["fingerprint"] in before and before[item["fingerprint"]]["status"] != "suppressed":
            item["status"] = "unchanged"
        else:
            item["status"] = "new"
    current = {f["fingerprint"] for f in found}
    return [{"fingerprint": fp, "title": old["title"], "severity": old["severity"],
             "formula": old["formula"]["name"] if old["formula"] else None}
            for fp, old in sorted(before.items()) if fp not in current]


def words(text):
    return set(re.findall(r"[a-z0-9]+", text.lower()))


def match_haystack(snapshot):
    """Each app and formula on this Mac with the words of its names, and whether it is one of Apple's apps."""
    haystack = [("app:" + a["name"], words(a["name"]) | words(a["bundle_id"]), a["bundle_id"].startswith("com.apple."))
                for a in snapshot["apps"]]
    brew = snapshot["brew"]
    if brew["present"]:
        names = {i["name"] for i in brew["installed"] or []}
        names.update(f["formula"] for f in (brew["vulns"] or {}).get("findings", []))
        haystack += [("formula:" + n, words(n), False) for n in sorted(names)]
    return haystack


def distinctive(text):
    return {w for w in words(text) if len(w) >= DISTINCTIVE_LENGTH and w not in GENERIC_WORDS}


def matched_on(entry, haystack):
    """What on this Mac shares a distinctive whole word with the entry's vendor or product.

    Apple's words are in every Apple bundle id, so an Apple entry matches on its product alone. One that names macOS
    (or OS X), Safari, WebKit, Xcode or Multiple Products points at APPLE_MATCH, one that names an Apple app installed
    here points at that app, and one for iOS, iPadOS or watchOS alone matches nothing.
    """
    if entry["vendorProject"].strip().lower() == "apple":
        product = " ".join(re.findall(r"[a-z0-9]+", entry["product"].lower()))
        if any(re.search(r"\b{}\b".format(name), product) for name in APPLE_MAC_PRODUCTS):
            return [APPLE_MATCH]
        wanted = distinctive(entry["product"])
        return [label for label, found, apple in haystack if apple and wanted & found][:MATCHES_PER_ENTRY]
    wanted = distinctive(entry["vendorProject"]) | distinctive(entry["product"])
    return [label for label, found, _ in haystack if wanted & found][:MATCHES_PER_ENTRY]


def kev_study(kev, previous, snapshot, now):
    """KEV entries added since the last scan saw the catalog, and the watermark for the next scan.

    dateAdded has no time of day, so the watermark is a date plus the ids seen on or after it. The date
    never passes today, so an entry dated in the future cannot hide the entries added before it.
    """
    mark = previous.get("kev_watermark") if previous else None
    catalog = kev["catalog"]
    if catalog is None:
        return [], mark
    entries = catalog["entries"]
    if mark is None:
        since = (now - timedelta(days=FIRST_RUN_KEV_DAYS)).strftime("%Y-%m-%d")
        added = [e for e in entries if e["dateAdded"] >= since]
    else:
        added = [e for e in entries if e["dateAdded"] >= mark["date"] and e["cveID"] not in mark["ids"]]
    date = min(max(e["dateAdded"] for e in entries), now.strftime("%Y-%m-%d"))
    seen = set()
    if mark is not None and mark["date"] >= date:
        date, seen = mark["date"], set(mark["ids"])
    mark = {"date": date, "ids": sorted(seen | {e["cveID"] for e in entries if e["dateAdded"] >= date})}
    haystack = match_haystack(snapshot)
    study = []
    for entry in sorted(added, key=lambda e: (e["dateAdded"], e["cveID"]), reverse=True):
        hits = matched_on(entry, haystack)
        study.append(dict(entry, possible_match=bool(hits), matched_on=hits))
    return study, mark


def tag_words(tags):
    return {w for t in tags for w in words(t) if len(w) >= TAG_WORD_LENGTH and w not in GENERIC_WORDS | FLAW_WORDS}


def tag_names(tags, label, found):
    """Whether a briefing's tags name this app or formula. An app needs one tag word among the words of its name. A
    formula needs a tag that holds every word of its name without its tap and @version, so Terraform names
    hashicorp/tap/terraform and PAM does not name pam-reattach."""
    if not label.startswith("formula:"):
        return bool(tag_words(tags) & found)
    name = words(label[len("formula:"):].rsplit("/", 1)[-1].split("@")[0])
    return any(name <= words(tag) and name & tag_words([tag]) for tag in tags)


def zero_wire_study(zero_wire, findings, snapshot):
    """The briefings that concern this Mac: those sharing a CVE id with a finding, which also gains the briefing's slug,
    and those whose tags name an app or formula here (a possible match)."""
    feed = zero_wire["feed"]
    if feed is None:
        return []
    haystack = match_haystack(snapshot)
    study = []
    for briefing in feed["briefings"]:
        joined = [f for f in findings if set(f["cves"]) & set(briefing["cves"])]
        for item in joined:
            item["zero_wire"].append(briefing["slug"])
        hits = [label for label, found, _ in haystack if tag_names(briefing["tags"], label, found)][:MATCHES_PER_ENTRY]
        if joined or hits:
            study.append({"slug": briefing["slug"], "title": briefing["title"], "last_reviewed": briefing["last_reviewed"],
                          "cves": briefing["cves"], "findings": [f["fingerprint"] for f in joined], "matched_on": hits})
    return study


def cves_in(snapshot):
    vulns = snapshot["brew"]["vulns"] if snapshot["brew"]["present"] else None
    if vulns is None:
        return set()
    return {c for item in vulns["findings"] for v in item["vulnerabilities"] for c in v["cves"]}


def rank(item):
    return (SEVERITIES.index(item["severity"]), not item["kev"], -(item["epss"] if item["epss"] is not None else -1.0),
            item["fingerprint"])


def hours_since(now, stamp):
    return None if stamp is None else round((now - parse_time(stamp)).total_seconds() / 3600, 1)


def analyze(snapshot, kev, epss, zero_wire, previous, suppressions, now, report_path):
    found = build_findings(snapshot, kev, epss["scores"], previous)
    # A finding carried from an earlier scan keeps that scan's slugs: the join starts over with this feed.
    for item in found:
        item["zero_wire"] = []
    resolved = mark_status(found, previous, suppressions, now)
    found.sort(key=rank)
    fingerprints = [f["fingerprint"] for f in found]
    assert len(fingerprints) == len(set(fingerprints)), "duplicate fingerprints: {}".format(fingerprints)
    new_kev, watermark = kev_study(kev, previous, snapshot, now)
    briefings = zero_wire_study(zero_wire, found, snapshot)
    counts = {s: sum(1 for f in found if f["severity"] == s and f["status"] != "suppressed") for s in SEVERITIES}
    counts["new"] = sum(1 for f in found if f["status"] == "new")
    counts["suppressed"] = sum(1 for f in found if f["status"] == "suppressed")
    counts["resolved"] = len(resolved)
    return {
        "schema": SCHEMA,
        "generated_at": format_time(now),
        "snapshot_taken_at": snapshot["taken_at"],
        "report_path": report_path,
        "kev": {"status": kev["status"], "fetched_at": kev["fetched_at"], "age_hours": hours_since(now, kev["fetched_at"]),
                "error": kev["error"], "entries": len(kev["catalog"]["entries"]) if kev["catalog"] else None,
                "left_out": kev["catalog"]["left_out"] if kev["catalog"] else []},
        "epss": {"status": epss["status"], "fetched_at": epss["fetched_at"], "error": epss["error"]},
        "zero_wire": {"status": zero_wire["status"], "fetched_at": zero_wire["fetched_at"],
                      "age_hours": hours_since(now, zero_wire["fetched_at"]), "error": zero_wire["error"],
                      "entries": len(zero_wire["feed"]["briefings"]) if zero_wire["feed"] else None,
                      "briefings": briefings},
        "counts": counts,
        "findings": found,
        "resolved": resolved,
        "new_kev": new_kev,
        "kev_watermark": watermark,
    }
