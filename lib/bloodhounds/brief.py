"""The brief: open findings grouped and ranked, with links to their sources, as Markdown for the chat or as JSON for the
pane above the prompt.

It reads findings.json and never scans. Advisory text, KEV names and Zero Wire titles stay out of the Markdown, which
Claude reads: it names findings by this plugin's own titles, vulnerabilities by id and briefings by slug.
"""
import re

from .analyze import SEVERITIES, rank, upgrade_counts
from .feeds import ZERO_WIRE_PAGE
from .report import by_formula, cell
from .status import STALE_HOURS
from .store import home_relative, parse_time

VERSION = 2
NETWORK_KINDS = ("sharing", "listener")
NOT_ACTIONS = ("brew-vuln", "brew-outdated", "coverage")
# The start of the fix analyze.upgrade_advice gives a formula Homebrew has no newer version of.
NO_NEWER = "Homebrew has no newer version"
CVE_ID = re.compile(r"CVE-\d{4}-\d{4,}")
FORMULA_NAME = re.compile(r"[a-z0-9][a-z0-9@._+-]*")
APPLE_RELEASES = "https://support.apple.com/en-us/100100"
SOURCES = (
    ("CISA KEV catalog", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"),
    ("FIRST EPSS", "https://www.first.org/epss/"),
    ("OSV", "https://osv.dev"),
    ("Apple security releases", APPLE_RELEASES),
    ("Cloudflare Radar Zero Wire", "https://radar.cloudflare.com/zero-wire"),
)


def cve_url(cve):
    """NVD's page for a CVE id, or None for any other text: a URL is never built from a string this check did not pass."""
    return "https://nvd.nist.gov/vuln/detail/" + cve if CVE_ID.fullmatch(cve) else None


def kev_url(cve):
    return "https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext=" + cve if CVE_ID.fullmatch(cve) else None


def formula_url(name):
    """Homebrew's page for a core formula; None for a tap formula (user/tap/name) or any name outside core's form."""
    return "https://formulae.brew.sh/formula/" + name if FORMULA_NAME.fullmatch(name) else None


def action(item):
    return {"fingerprint": item["fingerprint"], "severity": item["severity"], "title": item["title"], "fix": item["fix"],
            "is_new": item["status"] == "new", "network": item["kind"] in NETWORK_KINDS,
            "link": {"label": "Apple security releases", "url": APPLE_RELEASES} if item["kind"] == "os-update" else None}


def top_epss(group):
    """The highest EPSS score of any one CVE among a formula's advisories, with that CVE. EPSS scores one CVE at a time:
    it is never a combined chance for the formula."""
    scored = [(f["epss"], f["cves"]) for f in group if f["epss"] is not None]
    if not scored:
        return None
    score, cves = max(scored, key=lambda pair: pair[0])
    cve = next((c for c in cves if CVE_ID.fullmatch(c)), None)
    return {"score": score, "cve": cve, "url": cve_url(cve) if cve else None}


def homebrew_row(group, titles):
    """titles: each Zero Wire briefing's title by slug."""
    first = group[0]["formula"]
    slugs = list(dict.fromkeys(s for f in group for s in f["zero_wire"]))
    return {
        "formula": first["name"], "version": first["version"], "url": formula_url(first["name"]),
        "severities": {s: n for s in SEVERITIES for n in [sum(1 for f in group if f["severity"] == s)] if n},
        "worst": group[0]["severity"], "advisories": len(group),
        "cves": len({c for f in group for c in f["cves"]}), "kev": any(f["kev"] for f in group),
        "top_epss": top_epss(group), "upgrade_to": first["upgrade_to"],
        "upgrade": upgrade_counts(group) if first["upgrade_to"] else None,
        "fix": None if first["upgrade_to"] else group[0]["fix"],
        "briefings": [{"label": titles[s], "url": ZERO_WIRE_PAGE + s} for s in slugs],
    }


def shared_cves(groups):
    """CVEs that more than one formula carries, by the formulae that share them: each is one vulnerability, listed once
    per formula."""
    owners = {}
    for group in groups:
        for cve in {c for f in group for c in f["cves"]}:
            owners.setdefault(cve, []).append(group[0]["formula"]["name"])
    shared = {}
    for cve, names in sorted(owners.items()):
        if len(names) > 1:
            shared.setdefault(tuple(names), []).append({"cve": cve, "url": cve_url(cve)})
    return [{"formulae": list(names), "cves": cves} for names, cves in shared.items()]


def briefing_row(briefing, by_fingerprint):
    joined = [by_fingerprint[fp] for fp in briefing["findings"]]
    found = sorted({c for f in joined for c in f["cves"]} & set(briefing["cves"]))
    return {"slug": briefing["slug"], "title": briefing["title"], "url": ZERO_WIRE_PAGE + briefing["slug"],
            "last_reviewed": briefing["last_reviewed"], "found_cves": [{"cve": c, "url": cve_url(c)} for c in found],
            "formulae": sorted({f["formula"]["name"] for f in joined if f["formula"]}), "matched_on": briefing["matched_on"]}


def view(doc, now, home):
    """The brief's content as plain data, the pane's input: what --json prints."""
    open_findings = sorted((f for f in doc["findings"] if f["status"] != "suppressed"), key=rank)
    actions = sorted((f for f in open_findings if f["kind"] not in NOT_ACTIONS),
                     key=lambda f: (not f["kev"], SEVERITIES.index(f["severity"]), f["kind"] not in NETWORK_KINDS, rank(f)))
    groups = by_formula([f for f in open_findings if f["kind"] == "brew-vuln"])
    outdated = next((f["title"] for f in open_findings if f["kind"] == "brew-outdated"), None)
    age = int((now - parse_time(doc["generated_at"])).total_seconds() // 3600)
    return {
        "version": VERSION,
        "generated_at": doc["generated_at"],
        "age_hours": age,
        "stale": age >= STALE_HOURS,
        "counts": doc["counts"],
        "kev": doc["kev"]["status"],
        "epss": doc["epss"]["status"],
        "zero_wire": {"status": doc["zero_wire"]["status"], "briefings": [
            briefing_row(b, {f["fingerprint"]: f for f in doc["findings"]}) for b in doc["zero_wire"]["briefings"]]},
        "actions": [action(f) for f in actions],
        "homebrew": [homebrew_row(g, {b["slug"]: b["title"] for b in doc["zero_wire"]["briefings"]}) for g in groups],
        "shared": shared_cves(groups),
        "outdated": outdated,
        "new_kev": {"count": len(doc["new_kev"]), "matches": [
            {"cve": e["cveID"], "url": kev_url(e["cveID"]), "vendor": e["vendorProject"], "product": e["product"],
             "matched_on": e["matched_on"]} for e in doc["new_kev"] if e["possible_match"]]},
        "unknown": [{"title": f["title"], "fix": f["fix"]} for f in open_findings if f["kind"] == "coverage"],
        "report": home_relative(doc["report_path"], home),
        "sources": [{"label": label, "url": url} for label, url in SOURCES],
    }


def link(label, url):
    return "[{}]({})".format(cell(label), url) if url else cell(label)


def epss_cell(top):
    if top is None:
        return "unknown"
    return "{:.2f}%".format(top["score"] * 100) + (", " + link(top["cve"], top["url"]) if top["cve"] else "")


def severities_text(row):
    return ", ".join("{} {}".format(n, s) for s, n in row["severities"].items())


def plural(count, one, many):
    return "{} {}".format(count, one if count == 1 else many)


def main(data_dir, as_json, out, now, home):
    import json
    import os
    from .store import DataError, read_state
    doc = read_state(os.path.join(data_dir, "findings.json"))
    if doc is None:
        raise DataError("bloodhounds: no scan report yet. Run bloodhounds scan first.")
    brief = view(doc, now, home)
    out.write(json.dumps(brief) + "\n" if as_json else markdown(brief))
    return 0


def markdown(brief):
    """The brief as Markdown tables with links, for Claude to show as it is."""
    counts = brief["counts"]
    open_counts = " · ".join("{} {}".format(counts[s], s) for s in SEVERITIES if counts[s]) or "nothing"
    lines = ["## Security brief", "",
             "**{} open** · {} new · {} resolved · scanned {} h ago{}".format(
                 open_counts, counts["new"], counts["resolved"], brief["age_hours"],
                 " (stale: scan again)" if brief["stale"] else ""),
             "KEV catalog {} · EPSS {} · Zero Wire {}".format(brief["kev"], brief["epss"], brief["zero_wire"]["status"]), ""]
    if brief["actions"]:
        lines += ["### Fix first", "", "| Severity | Finding | Fix |", "| --- | --- | --- |"]
        for item in brief["actions"]:
            fix = cell(item["fix"]) + (" " + link(item["link"]["label"], item["link"]["url"]) if item["link"] else "")
            lines.append("| {} | {} | {} |".format(item["severity"], cell(item["title"]), fix))
        lines.append("")
    if brief["homebrew"]:
        lines += ["### Homebrew advisories", ""]
        upgradable = [row for row in brief["homebrew"] if row["upgrade_to"]]
        waiting = [row for row in brief["homebrew"] if not row["upgrade_to"] and row["fix"].startswith(NO_NEWER)]
        others = [row for row in brief["homebrew"] if not row["upgrade_to"] and not row["fix"].startswith(NO_NEWER)]
        if upgradable:
            lines += ["| Formula | Advisories | Top EPSS (one CVE) | In KEV | Upgrade |", "| --- | --- | --- | --- | --- |"]
            lines += ["| {} {} | {} | {} | {} | to {}: {} |".format(
                link(row["formula"], row["url"]), cell(row["version"]), severities_text(row), epss_cell(row["top_epss"]),
                "yes" if row["kev"] else "no", cell(row["upgrade_to"]), row["upgrade"]) for row in upgradable]
            lines.append("")
        if waiting:
            lines.append("Homebrew has no newer version yet, so these stay open: {}.".format(", ".join(
                "{} {} ({})".format(link(row["formula"], row["url"]), cell(row["version"]), severities_text(row)) for row in waiting)))
        lines += ["- {} {} ({}): {}".format(link(row["formula"], row["url"]), cell(row["version"]), severities_text(row),
                                            cell(row["fix"])) for row in others]
        for shared in brief["shared"]:
            names = " and ".join(shared["formulae"])
            if len(shared["cves"]) == 1:
                lines.append("{} is in {}: one vulnerability, listed once per formula.".format(
                    link(shared["cves"][0]["cve"], shared["cves"][0]["url"]), names))
            else:
                lines.append("{} CVEs are in {}: each is one vulnerability, listed once per formula.".format(len(shared["cves"]), names))
        if brief["outdated"]:
            lines.append(cell(brief["outdated"]) + ".")
        lines.append("")
    lines += ["### New in KEV", ""]
    matches = brief["new_kev"]["matches"]
    if not brief["new_kev"]["count"]:
        lines.append("Unknown: the KEV catalog is unavailable." if brief["kev"] == "unavailable" else "None since the last scan.")
    elif not matches:
        lines.append("{} since the last scan; none matches an app or formula here.".format(
            plural(brief["new_kev"]["count"], "entry", "entries")))
    else:
        lines.append("{} since the last scan; {}: {}.".format(
            plural(brief["new_kev"]["count"], "entry", "entries"), plural(len(matches), "possible match", "possible matches"),
            ", ".join("{} (matched on {})".format(link(m["cve"], m["url"]), cell(", ".join(m["matched_on"]))) for m in matches)))
    lines += ["", "### Zero Wire", ""]
    briefings = brief["zero_wire"]["briefings"]
    if brief["zero_wire"]["status"] == "unavailable":
        lines.append("Unknown: the Zero Wire feed is unavailable.")
    elif not briefings:
        lines.append("No briefing concerns this Mac.")
    for b in briefings:
        if b["found_cves"]:
            lines.append("- {}: {} in {}.".format(link(b["slug"], b["url"]), ", ".join(link(c["cve"], c["url"]) for c in b["found_cves"]),
                                                  cell(" and ".join(b["formulae"]))))
        else:
            lines.append("- {}: possible match (matched on {}).".format(link(b["slug"], b["url"]), cell(", ".join(b["matched_on"]))))
    lines.append("")
    if brief["unknown"]:
        lines += ["### Not checked", ""] + ["- {} {}".format(cell(u["title"]) + ".", cell(u["fix"])) for u in brief["unknown"]] + [""]
    lines += ["### Sources", "",
              " · ".join(link(s["label"], s["url"]) for s in brief["sources"]) + " · full report: `{}`".format(brief["report"])]
    return "\n".join(lines) + "\n"
