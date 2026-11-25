"""Test helpers: a fake Mac made of scripted commands, and a local feed server."""
import http.server
import json
import os
import plistlib
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "lib"))
BIN = os.path.join(ROOT, "bin", "bloodhounds")
PYTHON = ["/usr/bin/python3", "-I", "-S"]
# Listener processes for the fake lsof: Apple's own sleep, and the Python binary behind /usr/bin/python3,
# which lives in a developer tools folder outside Apple's system folders and keeps the argv[0] it is given.
LISTENER_COMMANDS = {
    "apple": ("/bin/sleep", ["600"]),
    "other": (os.path.join(sys.base_prefix, "Resources", "Python.app", "Contents", "MacOS", "Python"),
              ["-I", "-S", "-c", "import time; time.sleep(600)"]),
}
NOW = datetime(2026, 11, 20, 9, 0, 0, tzinfo=timezone.utc)

from bloodhounds import collect  # noqa: E402

DISPATCH = """#!/bin/bash
dir='{responses}'
key="$*"
key="k_${{key//[^A-Za-z0-9]/_}}"
emit() {{ while IFS= read -r line || [ -n "$line" ]; do printf '%s\\n' "$line"; done < "$1"; }}
if [ -f "$dir/$key.sleep" ]; then read -r pause < "$dir/$key.sleep"; sleep "$pause"; fi
if [ ! -f "$dir/$key.code" ]; then echo "fake {tool}: no response for: $*" >&2; exit 99; fi
[ -f "$dir/$key.out" ] && emit "$dir/$key.out"
[ -f "$dir/$key.err" ] && emit "$dir/$key.err" >&2
read -r code < "$dir/$key.code"
exit "$code"
"""

NOT_LOADED = 'Bad request.\nCould not find service "{}" in domain for system\n'


def response_key(args):
    return "k_" + re.sub(r"[^A-Za-z0-9]", "_", args)


class FakeMac:
    """Every command the collectors run, replaced by a script that answers from files.

    The argument lists come from collect.default_sources, so the tests drive the real ones.
    A command asked something it has no answer for exits 99, which a test sees as an error.
    """

    def __init__(self, root):
        self.root = root
        self.processes = []
        self.sources = collect.default_sources(os.path.join(root, "home"))
        self.sources["brew"] = {"argv": ["/opt/homebrew/bin/brew"], "timeout": 5}
        for name, source in list(self.sources.items()):
            if isinstance(source, dict):
                self.sources[name] = {"argv": [self._script(name)] + source["argv"][1:], "timeout": 5}
        self.sources["app_dirs"] = [os.path.join(root, "Applications")]
        self.sources["ard_flag"] = os.path.join(root, "RemoteManagement.launchd")
        os.makedirs(self.sources["app_dirs"][0])
        self.add_app("Example Editor", "com.example.editor", "3.1.0")
        self.clean()

    def _script(self, name):
        responses = os.path.join(self.root, "responses", name)
        os.makedirs(responses)
        path = os.path.join(self.root, "bin", name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "w") as handle:
            handle.write(DISPATCH.format(responses=responses, tool=name))
        os.chmod(path, 0o755)
        return path

    def args_of(self, name):
        """The fixed arguments a source passes, as the fake sees them."""
        return " ".join(self.sources[name]["argv"][1:])

    def respond(self, name, args, out="", err="", code=0, sleep=None):
        base = os.path.join(self.root, "responses", name, response_key(args))
        for suffix, value in ((".out", out), (".err", err), (".code", str(code))):
            with open(base + suffix, "w") as handle:
                handle.write(value)
        if sleep is not None:
            with open(base + ".sleep", "w") as handle:
                handle.write(str(sleep))

    def respond_fixed(self, name, out="", err="", code=0, sleep=None):
        self.respond(name, self.args_of(name), out, err, code, sleep)

    def add_app(self, name, bundle_id, version):
        self.add_bundle(name, plistlib.dumps({"CFBundleIdentifier": bundle_id, "CFBundleShortVersionString": version}))

    def add_bundle(self, name, info_plist):
        contents = os.path.join(self.sources["app_dirs"][0], name + ".app", "Contents")
        os.makedirs(contents)
        with open(os.path.join(contents, "Info.plist"), "wb") as handle:
            handle.write(info_plist)

    def brew_vulns(self, findings, complete=True, skipped=(), unscanned=None, outdated_without_sbom=(), code=0):
        doc = {
            "findings": findings,
            "skipped_formulae": list(skipped),
            "checked": 3,
            "complete": complete,
            "outdated_without_sbom": list(outdated_without_sbom),
            "unscanned_formulae": unscanned or {},
        }
        self.respond("brew", "vulns --json", out=json.dumps(doc), code=code)

    def clean(self):
        """A patched machine: everything on, nothing shared, no updates, no vulnerable formulae."""
        self.respond_fixed("sw_vers", out="ProductName:\t\tmacOS\nProductVersion:\t\t27.0\nBuildVersion:\t\t26A100\n")
        self.respond_fixed("softwareupdate", err="Software Update Tool\n\nFinding available software\nNo new software available.\n")
        self.respond_fixed("filevault", out="FileVault is On.\n")
        self.respond_fixed("sip", out="System Integrity Protection status: enabled.\n")
        self.respond_fixed("gatekeeper", out="assessments enabled\n")
        self.respond_fixed("firewall", out="Firewall is enabled. (State = 1)\n")
        self.respond_fixed("stealth", out="Firewall stealth mode is on\n")
        self.respond_fixed("profiles", out="Enrolled via DEP: No\nMDM enrollment: No\n")
        self.respond_fixed("systemextensionsctl", out="0 extension(s)\n")
        for label in ("com.openssh.sshd", "com.apple.screensharing", "com.apple.smbd"):
            self.respond("launchctl", "print system/" + label, err=NOT_LOADED.format(label), code=113)
        self.listeners([("exampled", "127.0.0.1:8080", "other")])
        self.respond("brew", "list --formula --versions", out="examplelib 1.0.0\notherlib 2.0.0\n")
        self.respond("brew", "list --cask --versions", out="example-cask 4.0\n")
        self.respond("brew", "outdated --json=v2 --greedy", out=json.dumps({"formulae": [], "casks": []}))
        self.brew_vulns([])

    def listeners(self, rows):
        """rows: (process name, lsof address, "apple" or "other", and optionally the argv[0] it runs under).

        Each row is a real process, so the scan reads a real executable path for its pid.
        """
        lines = []
        for row in rows:
            name, address, kind = row[:3]
            executable, args = LISTENER_COMMANDS[kind]
            process = subprocess.Popen([row[3] if len(row) > 3 else executable] + args, executable=executable)
            self.processes.append(process)
            lines += ["p{}".format(process.pid), "c" + name, "f5", "n" + address]
        self.respond_fixed("lsof", out="\n".join(lines) + "\n")

    def close(self):
        for process in self.processes:
            process.kill()
            process.wait()


class FeedServer:
    """Serves KEV and EPSS fixtures on 127.0.0.1 and records each request path."""

    def __init__(self):
        self.routes = {}
        self.requests = []
        server = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                server.requests.append(self.path)
                route = server.routes.get(self.path.split("?")[0])
                if route is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                status, body = route(self.path) if callable(route) else route
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def url(self, path):
        return "http://127.0.0.1:{}{}".format(self.httpd.server_address[1], path)

    def kev(self, entries):
        doc = {"title": "synthetic", "catalogVersion": "2099.01.01", "dateReleased": "2026-11-20T00:00:00.000Z",
               "count": len(entries), "vulnerabilities": entries}
        self.routes["/kev"] = (200, json.dumps(doc).encode())

    def epss(self, scores):
        def answer(path):
            asked = path.split("cve=", 1)[1].split(",") if "cve=" in path else []
            data = [{"cve": c, "epss": "{:.9f}".format(scores[c]), "percentile": "0.5", "date": "2026-11-20"}
                    for c in asked if c in scores]
            return 200, json.dumps({"status": "OK", "status-code": 200, "total": len(data), "data": data}).encode()
        self.routes["/epss"] = answer

    def zero_wire(self, items):
        doc = {"version": "https://jsonfeed.org/version/1.1", "title": "Zero Wire | Cloudflare Radar",
               "home_page_url": "https://radar.cloudflare.com/zero-wire", "items": items}
        self.routes["/zero-wire"] = (200, json.dumps(doc).encode())

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


DOWN_URL = "http://127.0.0.1:1/unreachable"


def kev_entry(cve, vendor, product, added, name="Synthetic vulnerability", description="Synthetic description."):
    return {"cveID": cve, "vendorProject": vendor, "product": product, "vulnerabilityName": name,
            "dateAdded": added, "shortDescription": description, "requiredAction": "Apply updates.",
            "dueDate": "2026-12-31", "knownRansomwareCampaignUse": "Unknown", "notes": "", "cwes": []}


def briefing(slug, title, cves, tags, reviewed="2026-11-19"):
    """A Zero Wire feed item shaped as Cloudflare Radar sends it, with the prose fields the scan must not keep."""
    url = "https://radar.cloudflare.com/zero-wire/" + slug
    return {"id": url, "url": url, "title": title, "summary": "Synthetic summary.", "content_text": "Synthetic body.",
            "date_published": reviewed + "T00:00:00Z", "date_modified": reviewed + "T00:00:00Z", "tags": tags,
            "_zero_wire": {"about": "https://radar.cloudflare.com/zero-wire/feed/schema.json", "slug": slug,
                           "main_action": "patch", "last_reviewed": reviewed, "summary": "Synthetic summary.",
                           "cves": cves, "recommended_action_steps": [{"text": "Synthetic step.", "links": []}],
                           "assessment_prompt": "Synthetic prompt.", "updates": [], "sources": []}}


def vuln(vuln_id, severity, summary="Synthetic advisory.", aliases=(), fixed=()):
    return {"id": vuln_id, "severity": severity, "summary": summary, "aliases": list(aliases), "fixed_versions": list(fixed)}


def formula(name, version, vulns):
    return {"formula": name, "version": version, "tag": version, "repo_url": "https://example.com/" + name,
            "vulnerabilities": vulns, "patched": []}


class ScanCase(unittest.TestCase):
    """A temp data folder, a fake Mac and a feed server, torn down after each test."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="bloodhounds-test-")
        self.data = os.path.join(self.tmp, "data")
        os.makedirs(self.data)
        self.mac = FakeMac(os.path.join(self.tmp, "mac"))
        self.feeds = FeedServer()
        self.feeds.kev([kev_entry("CVE-2099-9999", "Nobody", "Nothing Here", "2026-01-01")])
        self.feeds.epss({})
        self.feeds.zero_wire([briefing("synthetic-briefing", "Synthetic briefing", ["CVE-2099-9998"], ["Nothing Here"])])

    def tearDown(self):
        self.feeds.close()
        self.mac.close()
        shutil.rmtree(self.tmp)

    def scan(self, now=NOW, kev_url=None, epss_url=None, zero_wire_url=None):
        from bloodhounds import scan
        return scan.run(self.data, self.mac.sources, now,
                        kev_url=kev_url or self.feeds.url("/kev"),
                        epss_url=epss_url or self.feeds.url("/epss"),
                        zero_wire_url=zero_wire_url or self.feeds.url("/zero-wire"))

    def finding(self, doc, fingerprint):
        matches = [f for f in doc["findings"] if f["fingerprint"] == fingerprint]
        self.assertEqual(len(matches), 1, "expected one finding {}, got fingerprints {}".format(
            fingerprint, sorted(f["fingerprint"] for f in doc["findings"])))
        return matches[0]

    def fingerprints(self, doc, status=None):
        return sorted(f["fingerprint"] for f in doc["findings"] if status is None or f["status"] == status)

    def read(self, name):
        with open(os.path.join(self.data, name), encoding="utf-8") as handle:
            return handle.read()

    def cli(self, *args, env=None, stdin=""):
        environ = {"PATH": "/usr/bin:/bin", "BLOODHOUNDS_DATA_DIR": self.data, "HOME": os.path.join(self.tmp, "home")}
        environ.update(env or {})
        return subprocess.run(PYTHON + [BIN] + list(args), input=stdin, capture_output=True, text=True, env=environ, timeout=60)
