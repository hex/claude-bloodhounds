"""The CISA KEV catalog and FIRST EPSS scores: fetched, checked, and cached in the data folder.

A failed fetch keeps the last good cache and says how old it is. With no cache, the status is
"unavailable", and the report says KEV or EPSS is unknown.
"""
import json
import os
import re
import urllib.error
import urllib.request
from datetime import datetime, timedelta

from .store import format_time, parse_time, read_json, write_json

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"
KEV_MAX_AGE = timedelta(hours=20)
KEV_LIMIT = 32 * 1024 * 1024
EPSS_LIMIT = 4 * 1024 * 1024
EPSS_BATCH = 100
TIMEOUT = 30
USER_AGENT = "claude-bloodhounds"
CVE_ID = re.compile(r"^CVE-\d{4}-\d{4,}$")
DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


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
    except ValueError as error:
        raise FeedError("{} sent invalid JSON: {}".format(url, error))


def is_date(text):
    try:
        datetime.strptime(text, "%Y-%m-%d")
    except ValueError:
        return False
    return True


def parse_kev(doc):
    """Keeps the fields the analysis uses. One malformed entry rejects the whole catalog."""
    if not isinstance(doc, dict) or not isinstance(doc.get("vulnerabilities"), list):
        raise FeedError("the KEV catalog has no vulnerabilities list")
    if not doc["vulnerabilities"]:
        raise FeedError("the KEV catalog has no entries")
    entries = []
    for index, raw in enumerate(doc["vulnerabilities"]):
        if not isinstance(raw, dict):
            raise FeedError("KEV entry {} is not an object".format(index))
        cve, added = raw.get("cveID"), raw.get("dateAdded")
        if not (isinstance(cve, str) and CVE_ID.match(cve)):
            raise FeedError("KEV entry {} has an invalid cveID".format(index))
        if not (isinstance(added, str) and DATE.match(added) and is_date(added)):
            raise FeedError("KEV entry {} ({}) has an invalid dateAdded".format(index, cve))
        entries.append({
            "cveID": cve,
            "dateAdded": added,
            "vendorProject": str(raw.get("vendorProject") or "")[:200],
            "product": str(raw.get("product") or "")[:200],
            "vulnerabilityName": str(raw.get("vulnerabilityName") or "")[:300],
        })
    return {"catalog_version": str(doc.get("catalogVersion") or ""), "entries": entries}


def refresh_kev(data_dir, now, url=KEV_URL):
    """Returns {status: fresh|stale|unavailable, fetched_at, error, catalog}."""
    path = os.path.join(data_dir, "kev.json")
    cache = read_json(path)
    if cache is not None and now - parse_time(cache["fetched_at"]) < KEV_MAX_AGE:
        return {"status": "fresh", "fetched_at": cache["fetched_at"], "error": None, "catalog": cache}
    try:
        catalog = parse_kev(fetch_json(url, KEV_LIMIT))
    except FeedError as error:
        if cache is not None:
            return {"status": "stale", "fetched_at": cache["fetched_at"], "error": str(error), "catalog": cache}
        return {"status": "unavailable", "fetched_at": None, "error": str(error), "catalog": None}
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
        cache = read_json(path)
        if cache is None:
            return {"status": "unavailable", "fetched_at": None, "error": str(error), "scores": {}}
        kept = {c: s for c, s in cache["scores"].items() if c in cves}
        return {"status": "stale", "fetched_at": cache["fetched_at"], "error": str(error), "scores": kept}
    fetched_at = format_time(now)
    write_json(path, {"fetched_at": fetched_at, "scores": scores})
    return {"status": "fresh", "fetched_at": fetched_at, "error": None, "scores": scores}
