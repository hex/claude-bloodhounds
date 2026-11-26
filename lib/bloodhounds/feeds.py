"""The CISA KEV catalog, FIRST EPSS scores and Cloudflare Radar's Zero Wire briefings: fetched, checked, and cached
in the data folder.

A failed fetch keeps the last good cache and says how old it is. With no cache, the status is
"unavailable", and the report says KEV, EPSS or Zero Wire is unknown.
"""
import json
import os
import re
import unicodedata
import urllib.error
import urllib.request
from datetime import datetime, timedelta

from .store import DataError, format_time, parse_time, read_json, write_json

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
ZERO_WIRE_URL = "https://radar.cloudflare.com/zero-wire/feed?format=json"
# Each briefing's page: the feed's url for an item must be this followed by its slug.
ZERO_WIRE_PAGE = "https://radar.cloudflare.com/zero-wire/"
KEV_MAX_AGE = timedelta(hours=20)
ZERO_WIRE_MAX_AGE = timedelta(hours=20)
KEV_LIMIT = 32 * 1024 * 1024
EPSS_LIMIT = 4 * 1024 * 1024
ZERO_WIRE_LIMIT = 4 * 1024 * 1024
EPSS_BATCH = 100
TIMEOUT = 30
USER_AGENT = "claude-bloodhounds"
# \Z, not $, which also matches before a final newline; [0-9], not \d, which matches any script's digits.
CVE_ID = re.compile(r"\ACVE-[0-9]{4}-[0-9]{4,}\Z")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
SLUG = re.compile(r"\A[a-z0-9]+(-[a-z0-9]+)*\Z")
# Feed and app text is drawn in a terminal and quoted one field per line in the report. A control or format character
# (a line break, a direction change, a zero-width or tag character), a surrogate, a private-use or unassigned one, a
# variation selector, a Hangul filler or another character that draws a blank (a combining grapheme joiner, a Khmer
# inherent vowel, the Braille blank, the ideographic space, the object replacement character) can break a line or hide
# text, so text holding one is rejected.
HIDDEN_CATEGORIES = frozenset(("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp"))
INVISIBLE_CHARACTERS = frozenset("\u034f\u115f\u1160\u17b4\u17b5\u2800\u3000\u3164\ufffc\uffa0")
ZERO_WIRE_MAX_BRIEFINGS = 200
ZERO_WIRE_MAX_CVES = 100


def hides_characters(text):
    return any(unicodedata.category(c) in HIDDEN_CATEGORIES or c in INVISIBLE_CHARACTERS
               or "\ufe00" <= c <= "\ufe0f" or "\U000e0100" <= c <= "\U000e01ef" for c in text)


class FeedError(Exception):
    """A feed could not be fetched, or what came back is not the shape it should be."""


def fetch_json(url, limit):
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(request, timeout=TIMEOUT) as response:
            body = response.read(limit + 1)
    except urllib.error.HTTPError as error:
        raise FeedError("{} answered HTTP {}".format(url, error.code))
    except (urllib.error.URLError, OSError) as error:
        raise FeedError("could not fetch {}: {}".format(url, getattr(error, "reason", error)))
    if len(body) > limit:
        raise FeedError("{} sent more than {} bytes".format(url, limit))
    try:
        return json.loads(body)
    except (ValueError, RecursionError) as error:
        raise FeedError("{} sent invalid JSON: {}".format(url, error))


def is_date(text):
    try:
        datetime.strptime(text, "%Y-%m-%d")
    except ValueError:
        return False
    return True


def parse_kev(doc):
    """Keeps the fields the analysis uses. An entry with a malformed id or date rejects the whole catalog; one whose
    vendor, product or name hides characters is left out, and its CVE id listed in left_out."""
    if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), list):
        raise FeedError("the KEV catalog has no vulnerabilities list")
    if not doc["vulnerabilities"]:
        raise FeedError("the KEV catalog has no entries")
    entries, left_out = [], []
    for index, raw in enumerate(doc["vulnerabilities"]):
        if not isinstance(raw, dict):
            raise FeedError("KEV entry {} is not an object".format(index))
        cve, added = raw.get("cveID"), raw.get("dateAdded")
        if not (isinstance(cve, str) and CVE_ID.match(cve)):
            raise FeedError("KEV entry {} has an invalid cveID".format(index))
        if not (isinstance(added, str) and DATE.match(added) and is_date(added)):
            raise FeedError("KEV entry {} ({}) has an invalid dateAdded".format(index, cve))
        entry = {
            "cveID": cve,
            "dateAdded": added,
            "vendorProject": str(raw.get("vendorProject") or "")[:200],
            "product": str(raw.get("product") or "")[:200],
            "vulnerabilityName": str(raw.get("vulnerabilityName") or "")[:300],
        }
        if any(hides_characters(entry[field]) for field in ("vendorProject", "product", "vulnerabilityName")):
            left_out.append(cve)
        else:
            entries.append(entry)
    if not entries:
        raise FeedError("every KEV entry holds a control or invisible character")
    return {"catalog_version": str(doc.get("catalogVersion") or ""), "entries": entries, "left_out": left_out}


def kev_cache(cache):
    catalog = parse_kev({"vulnerabilities": cache.get("entries"), "catalogVersion": cache.get("catalog_version")})
    if catalog["left_out"]:
        raise FeedError("it holds an entry with a control or invisible character")
    left_out = cache.get("left_out")
    if not (isinstance(left_out, list) and all(isinstance(c, str) and CVE_ID.match(c) for c in left_out)):
        raise FeedError("it has an invalid left_out list")
    return dict(catalog, left_out=left_out)


def read_cache(path, parse, now):
    """The cache at path, checked again by parse as if just fetched, with its fetched_at, which must not be after now.

    Returns (cache, None), (None, None) when there is no cache, or (None, why) when it is malformed.
    """
    try:
        cache = read_json(path)
    except DataError:
        return None, "the cache {} is malformed: it is not valid JSON".format(os.path.basename(path))
    if cache is None:
        return None, None
    try:
        if not isinstance(cache, dict):
            raise FeedError("it is not an object")
        fetched_at = cache.get("fetched_at")
        try:
            fetched = parse_time(fetched_at)
        except (TypeError, ValueError):
            raise FeedError("it has an invalid fetched_at")
        if fetched > now:
            raise FeedError("it has a fetched_at after the scan")
        return dict(parse(cache), fetched_at=fetched_at), None
    except FeedError as error:
        return None, "the cache {} is malformed: {}".format(os.path.basename(path), error)


def failure(error, cache_error):
    return str(error) if cache_error is None else "{}; {}".format(error, cache_error)


def refresh_kev(data_dir, now, url=KEV_URL):
    """Returns {status: fresh|stale|unavailable, fetched_at, error, catalog}."""
    path = os.path.join(data_dir, "kev.json")
    cache, cache_error = read_cache(path, kev_cache, now)
    if cache is not None and now - parse_time(cache["fetched_at"]) < KEV_MAX_AGE:
        return {"status": "fresh", "fetched_at": cache["fetched_at"], "error": None, "catalog": cache}
    try:
        catalog = parse_kev(fetch_json(url, KEV_LIMIT))
    except FeedError as error:
        if cache is not None:
            return {"status": "stale", "fetched_at": cache["fetched_at"], "error": str(error), "catalog": cache}
        return {"status": "unavailable", "fetched_at": None, "error": failure(error, cache_error), "catalog": None}
    catalog["fetched_at"] = format_time(now)
    write_json(path, catalog)
    return {"status": "fresh", "fetched_at": catalog["fetched_at"], "error": None, "catalog": catalog}


def epss_score(value):
    """The API sends the score as a decimal string. A JSON number is accepted too, a boolean never."""
    if isinstance(value, bool) or not isinstance(value, (str, int, float)):
        raise FeedError("an EPSS row has an epss that is not a number from 0 to 1")
    try:
        score = float(value)
    except (ValueError, OverflowError):
        raise FeedError("an EPSS row has an epss that is not a number from 0 to 1")
    if not 0.0 <= score <= 1.0:
        raise FeedError("an EPSS row has an epss that is not a number from 0 to 1")
    return score


def parse_epss(doc):
    if not isinstance(doc, dict) or not isinstance(doc.get("data"), list):
        raise FeedError("the EPSS answer has no data list")
    scores = {}
    for row in doc["data"]:
        if not isinstance(row, dict) or "cve" not in row or "epss" not in row:
            raise FeedError("an EPSS row lacks a cve or an epss")
        if not (isinstance(row["cve"], str) and CVE_ID.match(row["cve"])):
            raise FeedError("an EPSS row has an invalid cve")
        scores[row["cve"]] = epss_score(row["epss"])
    return scores


def epss_cache(cache):
    scores = cache.get("scores")
    if not isinstance(scores, dict):
        raise FeedError("it has no scores object")
    return {"scores": parse_epss({"data": [{"cve": cve, "epss": score} for cve, score in scores.items()]})}


def refresh_epss(data_dir, cves, now, url=EPSS_URL):
    """Returns {status: fresh|stale|unavailable|not-needed, fetched_at, error, scores} for the given CVE ids."""
    if not cves:
        return {"status": "not-needed", "fetched_at": None, "error": None, "scores": {}}
    path = os.path.join(data_dir, "epss.json")
    wanted = sorted(cves)
    scores = {}
    try:
        for start in range(0, len(wanted), EPSS_BATCH):
            batch = wanted[start:start + EPSS_BATCH]
            scores.update(parse_epss(fetch_json(url + "?cve=" + ",".join(batch), EPSS_LIMIT)))
    except FeedError as error:
        cache, cache_error = read_cache(path, epss_cache, now)
        if cache is None:
            return {"status": "unavailable", "fetched_at": None, "error": failure(error, cache_error), "scores": {}}
        kept = {c: s for c, s in cache["scores"].items() if c in cves}
        return {"status": "stale", "fetched_at": cache["fetched_at"], "error": str(error), "scores": kept}
    fetched_at = format_time(now)
    write_json(path, {"fetched_at": fetched_at, "scores": scores})
    return {"status": "fresh", "fetched_at": fetched_at, "error": None, "scores": scores}


def short_text(value, limit):
    """A one-line string of 1 to limit characters with no hidden characters, else None."""
    if not isinstance(value, str) or hides_characters(value):
        return None
    value = value.strip()
    return value if 0 < len(value) <= limit else None


def parse_zero_wire(doc):
    """Keeps each briefing's slug, title, CVE ids, tags and review date: never its prose, which Claude would read in
    findings.json. One malformed briefing rejects the whole feed."""
    if not isinstance(doc, dict) or not isinstance(doc.get("items"), list):
        raise FeedError("the Zero Wire feed has no items list")
    if not doc["items"]:
        raise FeedError("the Zero Wire feed has no briefings")
    if len(doc["items"]) > ZERO_WIRE_MAX_BRIEFINGS:
        raise FeedError("the Zero Wire feed has more than {} briefings".format(ZERO_WIRE_MAX_BRIEFINGS))
    briefings = []
    seen = set()
    for index, item in enumerate(doc["items"]):
        extra = item.get("_zero_wire") if isinstance(item, dict) else None
        if not isinstance(extra, dict):
            raise FeedError("Zero Wire item {} has no _zero_wire object".format(index))
        slug = extra.get("slug")
        if not (isinstance(slug, str) and len(slug) <= 120 and SLUG.match(slug)):
            raise FeedError("Zero Wire item {} has an invalid slug".format(index))
        name = "Zero Wire item {} ({})".format(index, slug)
        if slug in seen:
            raise FeedError("{} repeats a slug".format(name))
        seen.add(slug)
        if item.get("url") != ZERO_WIRE_PAGE + slug:
            raise FeedError("{} has a url other than {}".format(name, ZERO_WIRE_PAGE + slug))
        title = short_text(item.get("title"), 200)
        if title is None:
            raise FeedError("{} has an invalid title".format(name))
        cves = extra.get("cves")
        if not (isinstance(cves, list) and all(isinstance(c, str) and CVE_ID.match(c) for c in cves)):
            raise FeedError("{} has an invalid CVE id".format(name))
        if len(cves) > ZERO_WIRE_MAX_CVES:
            raise FeedError("{} has more than {} CVE ids".format(name, ZERO_WIRE_MAX_CVES))
        tags = item.get("tags")
        if not (isinstance(tags, list) and len(tags) <= 40):
            raise FeedError("{} has an invalid tag list".format(name))
        kept_tags = [short_text(t, 60) for t in tags]
        if None in kept_tags:
            raise FeedError("{} has an invalid tag".format(name))
        reviewed = extra.get("last_reviewed")
        if not (isinstance(reviewed, str) and DATE.match(reviewed) and is_date(reviewed)):
            raise FeedError("{} has an invalid last_reviewed".format(name))
        briefings.append({"slug": slug, "title": title, "cves": cves, "tags": kept_tags, "last_reviewed": reviewed})
    return {"briefings": briefings}


def zero_wire_cache(cache):
    """The cached briefings, put back in the feed's shape so parse_zero_wire checks them as it checked the feed."""
    briefings = cache.get("briefings")
    if not (isinstance(briefings, list) and all(isinstance(b, dict) for b in briefings)):
        raise FeedError("it has no briefings list")
    return parse_zero_wire({"items": [{
        "url": ZERO_WIRE_PAGE + str(b.get("slug")), "title": b.get("title"), "tags": b.get("tags"),
        "_zero_wire": {"slug": b.get("slug"), "cves": b.get("cves"), "last_reviewed": b.get("last_reviewed")},
    } for b in briefings]})


def refresh_zero_wire(data_dir, now, url=ZERO_WIRE_URL):
    """Returns {status: fresh|stale|unavailable, fetched_at, error, feed}."""
    path = os.path.join(data_dir, "zero_wire.json")
    cache, cache_error = read_cache(path, zero_wire_cache, now)
    if cache is not None and now - parse_time(cache["fetched_at"]) < ZERO_WIRE_MAX_AGE:
        return {"status": "fresh", "fetched_at": cache["fetched_at"], "error": None, "feed": cache}
    try:
        feed = parse_zero_wire(fetch_json(url, ZERO_WIRE_LIMIT))
    except FeedError as error:
        if cache is not None:
            return {"status": "stale", "fetched_at": cache["fetched_at"], "error": str(error), "feed": cache}
        return {"status": "unavailable", "fetched_at": None, "error": failure(error, cache_error), "feed": None}
    feed = {"fetched_at": format_time(now), "briefings": feed["briefings"]}
    write_json(path, feed)
    return {"status": "fresh", "fetched_at": feed["fetched_at"], "error": None, "feed": feed}
