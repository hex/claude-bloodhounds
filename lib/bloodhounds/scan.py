"""One scan: collect, refresh the feeds, analyze, then write the report and findings.json, under a lock."""
import os

from . import analyze, collect, feeds, report, suppress
from .store import ScanLock, SchemaError, read_state, write_json, write_text


def load_previous(path):
    previous = read_state(path)
    if previous is not None and not isinstance(previous.get("findings"), list):
        raise SchemaError(path)
    return previous


def run(data_dir, sources, now, kev_url=feeds.KEV_URL, epss_url=feeds.EPSS_URL, zero_wire_url=feeds.ZERO_WIRE_URL):
    findings_path = os.path.join(data_dir, "findings.json")
    report_path = os.path.join(data_dir, "report.md")
    with ScanLock(os.path.join(data_dir, "scan.lock")):
        # Refuse a findings file of another schema before a minute of collecting.
        previous = load_previous(findings_path)
        snapshot = collect.take_snapshot(sources, now)
        write_json(os.path.join(data_dir, "snapshot.json"), snapshot)
        kev = feeds.refresh_kev(data_dir, now, kev_url)
        epss = feeds.refresh_epss(data_dir, analyze.cves_in(snapshot), now, epss_url)
        zero_wire = feeds.refresh_zero_wire(data_dir, now, zero_wire_url)
        doc = analyze.analyze(snapshot, kev, epss, zero_wire, previous, suppress.load(data_dir), now, report_path)
        write_text(report_path, report.render(doc, snapshot))
        write_json(findings_path, doc)
        return doc
