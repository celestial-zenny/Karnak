#!/usr/bin/env python3
"""`karnak web`, the hosted scanner, over real HTTP with the clone step faked.

The clone is replaced by a copy of a local fixture, so this needs no network; everything
else (parsing, quotas, the worker pool, scanning, rendering, headers) is the real code.

What it asserts:
  * only owner/repo on github.com is accepted; hosts, schemes, ssh forms, paths and dot
    names are refused, and the clone URL is rebuilt from the two names
  * the landing page's script carries the response's CSP nonce, and nothing loads from
    another origin
  * a scan runs, reports findings masked, offers downloads, and deletes its clone
  * writes need JSON from this origin, with a bounded body
  * a repeat of a recent scan is reused; the hourly quota and the queue limit hold;
    a spoofed client-IP header does not dodge the quota unless that header is trusted
  * private/missing repos and oversized repos fail with plain explanations
  * finished reports expire

Run:  python3 dev/smoke_web.py
Exit: 0 if every assertion holds, 1 otherwise.
"""

from __future__ import annotations

import http.client
import json
import re
import shutil
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from karnak_scan.core.git import GitError  # noqa: E402
from karnak_scan.web.server import Settings, WebApp, make_server, parse_repo  # noqa: E402

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"  # AWS's documented example
failures: List[str] = []


def check(ok: bool, message: str) -> None:
    if not ok:
        failures.append(message)


class FakeGitHub:
    """Stands in for clone_https: records each URL and copies a fixture into place."""

    def __init__(self, fixture: Path) -> None:
        self.fixture = fixture
        self.urls: List[str] = []
        self.dests: List[Path] = []
        self.gate: Optional[threading.Event] = None
        self.fail: Dict[str, str] = {}

    def __call__(self, url: str, dest: Path, *, depth: int, timeout: float) -> None:
        self.urls.append(url)
        self.dests.append(dest)
        if self.gate is not None:
            self.gate.wait(10)
        for needle, message in self.fail.items():
            if needle in url:
                raise GitError(message)
        shutil.copytree(self.fixture, dest)


class Client:
    def __init__(self, port: int) -> None:
        self.port = port

    def request(self, method: str, path: str, body: Optional[bytes] = None,
                headers: Optional[Dict[str, str]] = None) -> Tuple[int, Dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        sent = {"Host": f"127.0.0.1:{self.port}"}
        sent.update(headers or {})
        conn.request(method, path, body=body, headers=sent)
        r = conn.getresponse()
        data = r.read()
        out = {k.lower(): v for k, v in r.getheaders()}
        conn.close()
        return r.status, out, data

    def scan(self, repo: str, headers: Optional[Dict[str, str]] = None) -> Tuple[int, dict]:
        h = {"Content-Type": "application/json"}
        h.update(headers or {})
        status, _, body = self.request("POST", "/api/scans", json.dumps({"repo": repo}).encode(), h)
        return status, json.loads(body or b"{}")

    def wait(self, job_id: str) -> dict:
        deadline = time.time() + 30
        state: dict = {}
        while time.time() < deadline:
            _, _, body = self.request("GET", f"/api/scans/{job_id}")
            state = json.loads(body)
            if state.get("state") in ("done", "error") or "error" in state and "state" not in state:
                return state
            time.sleep(0.05)
        return state


def server(settings: Settings, fake: FakeGitHub):
    app = WebApp(settings, clone=fake)
    httpd, app = make_server("127.0.0.1", 0, app)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    return httpd, app, Client(httpd.server_address[1])


def check_parsing() -> None:
    good = {
        "owner/repo": ("owner", "repo"),
        "github.com/we45/Vulnerable-Flask-App": ("we45", "Vulnerable-Flask-App"),
        "https://github.com/a-b/c.d_e.git": ("a-b", "c.d_e"),
        "  https://www.github.com/x/y/  ": ("x", "y"),
    }
    for text, want in good.items():
        try:
            check(parse_repo(text) == want, f"parse_repo({text!r}) gave {parse_repo(text)}")
        except ValueError:
            check(False, f"parse_repo refused a valid repository: {text!r}")
    bad = [
        "http://169.254.169.254/latest/meta-data", "https://github.com.evil.com/o/r",
        "https://evil.com/github.com/o/r", "git@github.com:o/r.git", "file:///etc/passwd",
        "ssh://github.com/o/r", "o/..", "o/.", "github.com/onlyowner", "-o/r", "o--o/r",
        "https://github.com/o/r/tree/main", "o/r?x=1", "o/r#x", "o/r\nX-Injected: 1", "",
        "https://user:pw@github.com/o/r", "https://github.com:22/o/r",
    ]
    for text in bad:
        try:
            parse_repo(text)
            check(False, f"parse_repo accepted {text!r}")
        except ValueError:
            pass
    print(f"parsing:     {len(good)} valid forms accepted, {len(bad)} hostile forms refused")


def main() -> int:
    check_parsing()
    with tempfile.TemporaryDirectory() as tmp:
        fixture = Path(tmp) / "fixture"
        fixture.mkdir()
        (fixture / "settings.py").write_text(f'AWS_ACCESS_KEY_ID = "{AWS_KEY}"\n', encoding="utf-8")
        (fixture / "deploy.py").write_text('import os\nos.system("rsync " + target)\n', encoding="utf-8")
        workdir = Path(tmp) / "work"
        workdir.mkdir()

        fake = FakeGitHub(fixture)
        settings = Settings(offline=True, per_client_per_hour=3, max_queue=5, workdir=str(workdir))
        httpd, app, c = server(settings, fake)
        try:
            run_main(c, fake, workdir)
        finally:
            httpd.shutdown()
            httpd.server_close()

        run_limits(fixture, workdir)

    print()
    if failures:
        for problem in failures:
            print(f"FAIL: {problem}")
        return 1
    print(
        "PASS: only github.com owner/repo accepted and the clone URL rebuilt, nonce-locked "
        "self-contained pages, scans masked and cleaned up, JSON same-origin writes, reuse, "
        "quota (unspoofable), queue limit, friendly failures, expiry"
    )
    return 0


def run_main(c: Client, fake: FakeGitHub, workdir: Path) -> None:
    status, headers, body = c.request("GET", "/")
    page = body.decode()
    csp = headers.get("content-security-policy", "")
    nonce = re.search(r"'nonce-([^']+)'", csp)
    check(status == 200 and "Find what your code" in page, "the landing page did not render")
    check(bool(nonce) and f'<script nonce="{nonce.group(1)}">' in page, "the page script lacks the CSP nonce")
    check("frame-ancestors 'none'" in csp and "default-src 'none'" in csp, f"weak landing CSP: {csp}")
    check(not re.search(r'(?:src|@import|url\()\s*=?\s*["\']?https?://', page), "the landing page loads something remotely")
    check(headers.get("referrer-policy") == "no-referrer", "pages send a Referer")

    status, job = c.scan("https://github.com/acme/widgets")
    check(status == 202 and re.fullmatch(r"[A-Za-z0-9_-]{16}", job.get("id", "")), f"starting a scan: {status} {job}")
    state = c.wait(job["id"])
    print(f"scan:        {state.get('state')} {state.get('summary')}")
    check(state.get("state") == "done", f"the scan did not finish: {state}")
    check(fake.urls == ["https://github.com/acme/widgets.git"], f"the clone URL was not rebuilt: {fake.urls}")
    check(not any(workdir.iterdir()), "the clone was left on disk after the scan")

    status, headers, body = c.request("GET", f"/s/{job['id']}/report.html")
    report = body.decode()
    check(status == 200 and "acme/widgets" in report and "AWS access key ID" in report, "the report is missing its findings")
    check(AWS_KEY not in report, "the report printed the key in full")
    check("frame-ancestors 'self'" in headers.get("content-security-policy", ""), "the report CSP is wrong")
    status, headers, _ = c.request("GET", f"/s/{job['id']}/report.sarif?download=1")
    check(status == 200 and "attachment;" in headers.get("content-disposition", ""), "SARIF download is not an attachment")
    status, _, body = c.request("GET", f"/s/{job['id']}")
    check(status == 200 and "acme/widgets" in body.decode(), "the scan page did not render")

    again_status, again = c.scan("github.com/ACME/widgets")
    check(again.get("id") == job["id"] and len(fake.urls) == 1, "a repeat scan was not reused")

    status, _, _ = c.request("POST", "/api/scans", b"repo=a/b", {"Content-Type": "application/x-www-form-urlencoded"})
    check(status == 415, f"form-encoded POST: {status}, not 415")
    status, _ = c.scan("a/b", {"Origin": "https://evil.example"})
    check(status == 403, f"foreign Origin: {status}, not 403")
    status, _, _ = c.request("POST", "/api/scans", b"{" + b" " * 5000 + b"}", {"Content-Type": "application/json"})
    check(status == 400, f"oversized body: {status}, not 400")
    status, body = c.scan("http://169.254.169.254/latest")
    check(status == 400 and "public GitHub repository" in body.get("error", ""), "a metadata URL was not refused")
    status, _, _ = c.request("GET", "/s/AAAAAAAAAAAAAAAA")
    check(status == 404, "an unknown scan id did not 404")

    fake.fail["private-thing"] = "fatal: could not read Username for 'https://github.com': terminal prompts disabled"
    status, job2 = c.scan("acme/private-thing")
    state = c.wait(job2["id"])
    check(state.get("state") == "error" and "private" in state.get("error", ""), f"private repo message: {state}")
    status, _ = c.scan("acme/third")
    check(status == 202, f"third scan within quota: {status}")
    status, body = c.scan("acme/fourth")
    check(status == 429, f"over the hourly quota: {status}, not 429")
    status, _ = c.scan("acme/fifth", {"X-Forwarded-For": "203.0.113.9", "Fly-Client-IP": "203.0.113.9"})
    check(status == 429, "a spoofed client-IP header dodged the quota")


def run_limits(fixture: Path, workdir: Path) -> None:
    # Queue limit: hold the clone so jobs pile up.
    fake = FakeGitHub(fixture)
    fake.gate = threading.Event()
    httpd, app, c = server(Settings(offline=True, workers=1, max_queue=2, per_client_per_hour=50, workdir=str(workdir)), fake)
    try:
        s1, _ = c.scan("q/one")
        s2, _ = c.scan("q/two")
        s3, body = c.scan("q/three")
        check((s1, s2, s3) == (202, 202, 503), f"queue limit: {(s1, s2, s3)}")
        fake.gate.set()
    finally:
        httpd.shutdown()
        httpd.server_close()

    # Trusted proxy header: separate quotas per real client, as behind Fly.io.
    fake = FakeGitHub(fixture)
    httpd, app, c = server(Settings(offline=True, per_client_per_hour=1, trust_client_ip_header="Fly-Client-IP",
                                    workdir=str(workdir)), fake)
    try:
        a, _ = c.scan("t/one", {"Fly-Client-IP": "198.51.100.1"})
        b, _ = c.scan("t/two", {"Fly-Client-IP": "198.51.100.2"})
        d, _ = c.scan("t/three", {"Fly-Client-IP": "198.51.100.1"})
        check((a, b, d) == (202, 202, 429), f"per-client quota behind a trusted proxy: {(a, b, d)}")
    finally:
        httpd.shutdown()
        httpd.server_close()

    # Size cap and expiry.
    fake = FakeGitHub(fixture)
    httpd, app, c = server(Settings(offline=True, max_repo_bytes=10, report_ttl=0.3, workdir=str(workdir)), fake)
    try:
        _, job = c.scan("big/repo")
        state = c.wait(job["id"])
        check(state.get("state") == "error" and "larger than" in state.get("error", ""), f"size cap: {state}")
        time.sleep(0.5)
        status, _, _ = c.request("GET", f"/api/scans/{job['id']}")
        check(status == 404, "a finished report did not expire")
    finally:
        httpd.shutdown()
        httpd.server_close()
    check(not any(workdir.iterdir()), "a clone was left on disk")
    print("limits:      queue limit, trusted per-client quota, size cap and expiry hold")


if __name__ == "__main__":
    sys.exit(main())
