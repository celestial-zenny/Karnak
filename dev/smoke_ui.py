#!/usr/bin/env python3
"""`karnak ui`: the local web server, driven over real HTTP on loopback.

A server that reads folders and runs scans is reachable by every web page the user has
open, so most of what this checks is the lock on the door:

  * it binds 127.0.0.1 only
  * no token, wrong token, or a foreign Host header (DNS rebinding) gets 403
  * a write needs `application/json` and, when an Origin is sent, a local one
  * responses are no-store and no-referrer; the app page cannot be framed, the report
    can only be framed by the app; the page's script runs on a per-response nonce
  * the page never uses innerHTML, because folder names are untrusted text

And then that it works: the folder picker hides dot-folders, a scan started over the API
finishes, and the HTML/JSON/SARIF downloads carry findings without a credential in full.

Run:  python3 dev/smoke_ui.py
Exit: 0 if every assertion holds, 1 otherwise.
"""

from __future__ import annotations

import http.client
import json
import sys
import tempfile
import threading
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(HERE))

import smoke  # noqa: E402  - reuse its fixture, so credential literals live in one place

from karnak_scan import ui  # noqa: E402

failures: List[str] = []


def check(ok: bool, message: str) -> None:
    if not ok:
        failures.append(message)


class Client:
    def __init__(self, port: int, token: str) -> None:
        self.port = port
        self.token = token

    def request(
        self,
        method: str,
        path: str,
        *,
        token: Optional[str] = "header",
        host: Optional[str] = None,
        body: Optional[bytes] = None,
        headers: Optional[Dict[str, str]] = None,
    ) -> Tuple[int, Dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        sent = {"Host": host or f"127.0.0.1:{self.port}"}
        if token == "header":
            sent["X-Recon-Token"] = self.token
        elif token == "query":
            path += ("&" if "?" in path else "?") + f"t={self.token}"
        elif token:
            sent["X-Recon-Token"] = token
        sent.update(headers or {})
        conn.request(method, path, body=body, headers=sent)
        resp = conn.getresponse()
        data = resp.read()
        out = {k.lower(): v for k, v in resp.getheaders()}
        conn.close()
        return resp.status, out, data

    def post_scan(self, payload: dict, **kw) -> Tuple[int, Dict[str, str], bytes]:
        headers = {"Content-Type": "application/json"}
        headers.update(kw.pop("headers", {}))
        return self.request("POST", "/api/scan", body=json.dumps(payload).encode(), headers=headers, **kw)


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "project"
        root.mkdir()
        smoke.build_fixture(root)
        (root / "requirements.txt").write_text("", encoding="utf-8")
        (root / "src").mkdir()
        (root / ".hidden").mkdir()

        httpd, app = ui.make_server(root.parent)
        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        c = Client(app.port, app.token)
        try:
            run_checks(c, httpd, app, root)
            check_quit(c, app, thread)
        finally:
            httpd.shutdown()
            httpd.server_close()
            thread.join(timeout=5)
        check_idle(root)
        check_launcher()

    print()
    if failures:
        for problem in failures:
            print(f"FAIL: {problem}")
        return 1
    print(
        "PASS: loopback only, token and Host enforced, JSON and local Origin required for "
        "writes, no-store/no-referrer/framing headers set, nonce-locked script, no innerHTML; "
        "picker hides dot-folders, API scan finishes, downloads carry findings and no secrets; "
        "Quit guarded and stops the server; idle shutdown waits for heartbeats and scans"
    )
    return 0


def check_quit(c: Client, app: "ui.App", thread: threading.Thread) -> None:
    """Quit is a write: token and local Origin required, and it really stops the server."""
    status, _, _ = c.request("POST", "/api/quit", token=None, body=b"{}", headers={"Content-Type": "application/json"})
    check(status == 403, f"quit without a token: {status}, not 403")
    status, _, _ = c.request("POST", "/api/quit", body=b"{}", headers={"Content-Type": "application/json", "Origin": "https://evil.example"})
    check(status == 403, f"quit from a foreign Origin: {status}, not 403")
    time.sleep(0.2)
    if not thread.is_alive():
        check(False, "a refused quit stopped the server anyway")
        return
    status, _, _ = c.request("POST", "/api/quit", body=b"{}", headers={"Content-Type": "application/json"})
    check(status == 200, f"quit: {status}")
    thread.join(timeout=5)
    check(not thread.is_alive(), "the server kept running after Quit")
    print(f"quit:        server stopped: {not thread.is_alive()}")


def check_idle(root: Path) -> None:
    """The double-click app's idle shutdown: heartbeats and running scans keep it up."""
    httpd, app = ui.make_server(root)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    c = Client(app.port, app.token)
    ui.watch_idle(app, 0.4, interval=0.05)
    for _ in range(8):  # 0.8s of heartbeats, twice the timeout
        c.request("GET", "/api/ping")
        time.sleep(0.1)
    check(thread.is_alive(), "the server stopped while the page was sending heartbeats")
    busy = ui.Job(root, online=False, include_tests=False)  # state "running"
    app.job = busy
    time.sleep(0.8)
    check(thread.is_alive(), "the server stopped while a scan was running")
    busy.state = "done"
    thread.join(timeout=3)
    check(not thread.is_alive(), "the server did not stop once idle")
    httpd.server_close()
    print(f"idle:        kept alive by heartbeats and a running scan, stopped when idle: {not thread.is_alive()}")


def check_launcher() -> None:
    from karnak_scan import app as launcher

    check(launcher._user_args(["-psn_0_12345"]) == [], "the macOS -psn_ argument was not ignored")
    check(launcher._user_args(["code", "."]) == ["code", "."], "launcher dropped real arguments")
    check('id="quit"' in ui._PAGE and "/api/ping" in ui._PAGE, "the page lacks the Quit button or heartbeat")


def run_checks(c: Client, httpd, app: "ui.App", root: Path) -> None:
    print(f"server:      127.0.0.1:{app.port}")
    check(httpd.server_address[0] == "127.0.0.1", f"bound to {httpd.server_address[0]}, not loopback")

    # --- the door --------------------------------------------------------------------
    status, _, _ = c.request("GET", "/", token=None)
    check(status == 403, f"no token: {status}, not 403")
    status, _, _ = c.request("GET", "/api/dirs", token="not-the-token")
    check(status == 403, f"wrong token: {status}, not 403")
    status, _, _ = c.request("GET", "/", token="query", host=f"evil.example:{app.port}")
    check(status == 403, f"foreign Host header (DNS rebinding): {status}, not 403")

    status, headers, body = c.request("GET", "/", token="query")
    check(status == 200, f"the app page with a token: {status}")
    csp = headers.get("content-security-policy", "")
    check("script-src 'nonce-" in csp and "frame-ancestors 'none'" in csp, f"app page CSP: {csp!r}")
    nonce = csp.split("'nonce-", 1)[-1].split("'", 1)[0]
    check(f'<script nonce="{nonce}">' in body.decode(), "the page script does not carry the CSP nonce")
    check(headers.get("cache-control") == "no-store", "responses are cacheable")
    check(headers.get("referrer-policy") == "no-referrer", "responses send a Referer")
    check("innerHTML" not in ui._PAGE, "the page uses innerHTML; folder names are untrusted text")
    _, again, _ = c.request("GET", "/", token="query")
    check(again.get("content-security-policy") != csp, "the script nonce is reused across responses")

    # --- the picker ------------------------------------------------------------------
    status, _, body = c.request("GET", f"/api/dirs?path={root}")
    listing = json.loads(body)
    names = [d["name"] for d in listing.get("dirs", [])]
    print(f"picker:      {listing.get('path')} -> {names}")
    check(status == 200 and "src" in names, f"the picker did not list src/: {names}")
    check(".hidden" not in names, "the picker shows dot-folders")
    check(listing.get("is_project") is True, "a folder with requirements.txt is not marked a project")
    status, _, _ = c.request("GET", f"/api/dirs?path={root / 'nope'}")
    check(status == 400, f"a missing folder: {status}, not 400")

    # --- writes ----------------------------------------------------------------------
    status, _, _ = c.request("POST", "/api/scan", body=b"path=/", headers={"Content-Type": "application/x-www-form-urlencoded"})
    check(status == 415, f"a form-encoded POST (cross-site form shape): {status}, not 415")
    status, _, _ = c.post_scan({"path": str(root)}, headers={"Origin": "https://evil.example"})
    check(status == 403, f"a foreign Origin: {status}, not 403")
    status, _, _ = c.post_scan({"path": str(root / "missing")})
    check(status == 400, f"scanning a missing folder: {status}, not 400")

    busy = ui.Job(root, online=False, include_tests=False)
    app.job = busy
    status, _, _ = c.post_scan({"path": str(root), "online": False})
    check(status == 409, f"a second scan while one runs: {status}, not 409")
    app.job = None

    status, _, _ = c.request("GET", "/report.html", token="query")
    check(status == 404, f"a report before any scan: {status}, not 404")

    # --- a real scan -----------------------------------------------------------------
    status, _, body = c.post_scan({"path": str(root), "online": False, "include_tests": False})
    check(status == 202, f"starting a scan: {status} {body[:200]!r}")
    deadline = time.time() + 60
    state: dict = {}
    while time.time() < deadline:
        _, _, body = c.request("GET", "/api/scan")
        state = json.loads(body)
        if state.get("state") != "running":
            break
        time.sleep(0.1)
    print(f"scan:        {state.get('state')} in {state.get('elapsed')}s, summary {state.get('summary')}")
    check(state.get("state") == "done", f"the scan did not finish: {state}")
    check((state.get("summary") or {}).get("total", 0) > 0, "the scan found nothing in the fixture")

    status, headers, body = c.request("GET", "/report.html?download=1", token="query")
    page = body.decode()
    check(status == 200 and "AWS access key ID" in page, "the HTML report lacks the planted AWS key finding")
    check("attachment;" in headers.get("content-disposition", ""), "download=1 is not an attachment")
    check("frame-ancestors 'self'" in headers.get("content-security-policy", ""), "the report CSP is wrong")
    status, _, body = c.request("GET", "/report.json", token="query")
    check(status == 200 and json.loads(body)["findings"], "the JSON download is empty or broken")
    status, _, body = c.request("GET", "/report.sarif", token="query")
    check(status == 200 and json.loads(body)["version"] == "2.1.0", "the SARIF download is broken")
    for label, text in (("html", page), ("json", body.decode())):
        for secret in ("AKIAIOSFODNN7EXAMPLE", "ghp_16C7e42F292c6912E7710c838347Ae178B4a", "s3cr3tP4ssw0rd99"):
            check(secret not in text, f"{label} download leaked {secret[:8]}... in full")


if __name__ == "__main__":
    sys.exit(main())
