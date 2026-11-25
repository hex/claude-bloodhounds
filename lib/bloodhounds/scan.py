"""One scan: collect, refresh the feeds, analyze, then write the report and findings.json, under a lock."""
import os

from . import analyze, collect, feeds, report, suppress
from .store import DataError, ScanLock, read_json, write_json, write_text


def load_previous(path):
    previous = read_json(path)
    if previous is not None and (previous.get("schema") != 1 or not isinstance(previous.get("findings"), list)):
        raise DataError("bloodhounds: {} is not a schema 1 findings file; move it away to start over".format(path))
    return previous


def run(data_dir, sources, now, kev_url=feeds.KEV_URL, epss_url=feeds.EPSS_URL):
    findings_path = os.path.join(data_dir, "findings.json")
    report_path = os.path.join(data_dir, "report.md")
    with ScanLock(os.path.join(data_dir, "scan.lock")):
        snapshot = collect.take_snapshot(sources, now)
        write_json(os.path.join(data_dir, "snapshot.json"), snapshot)
        kev = feeds.refresh_kev(data_dir, now, kev_url)
        epss = feeds.refresh_epss(data_dir, analyze.cves_in(snapshot), now, epss_url)
        doc = analyze.analyze(snapshot, kev, epss, load_previous(findings_path), suppress.load(data_dir), now, report_path)
        write_text(report_path, report.render(doc, snapshot))
        write_json(findings_path, doc)
        return doc
