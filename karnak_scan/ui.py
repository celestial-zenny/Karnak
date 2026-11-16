"""`karnak ui`: the scanner as a page in your browser, for people who do not use a terminal.

A small web server on this computer serves one page: pick a folder, press Scan, read the
results, download the report. It runs the same scan as `karnak code` (`cli.code_payload`)
and shows the same HTML report (`report.html`), so the two can never disagree.

A local server that reads files and runs scans is an attractive target for any web page
the user happens to have open, so it is locked down the same way a desktop app would be:

* **Loopback only.** It binds 127.0.0.1 and nothing else; there is no option to change
  that. A LAN-reachable version of this would let anyone on the café wifi read your code.
* **A secret token in the URL.** Printed once and opened for you. Every request must
  carry it, so another site cannot drive the server even though it can reach localhost.
* **Host header checked**, which defeats DNS rebinding (a hostile domain re-pointed at
  127.0.0.1 would otherwise count as same-origin).
* **Writes need JSON and a matching Origin**, so a cross-site form post cannot start one.
* **No-store, no-referrer, frame-ancestors locked**, so the token never lands in a cache
  or a Referer header, and the page cannot be framed for clickjacking.
* **The page builds the DOM with textContent only.** Folder names are attacker-chosen
  data as far as the page is concerned.

Launched from the double-click app (`karnak_scan.app`) there is no terminal to press
Ctrl+C in, so the page has a Quit button, sends a heartbeat while it is open, and the
server stops itself once no page has been open for a while and no scan is running.

Standard library only, like the rest of the project.
"""

from __future__ import annotations

import hmac
import io
import json
import os
import secrets
import threading
import time
import urllib.parse
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional

from . import __version__
from .core.context import Config
from .report import ReportPayload, json_out, sarif
from .report import html as html_report
from .web import brand

MAX_LISTED_DIRS = 500


class Job:
    """The one scan this server knows about: the latest. A local tool needs no queue."""

    def __init__(self, path: Path, *, online: bool, include_tests: bool) -> None:
        self.id = secrets.token_hex(6)
        self.path = path
        self.online = online
        self.include_tests = include_tests
        self.state = "running"  # running | done | error
        self.stage = "Finding files"
        self.error: Optional[str] = None
        self.payload: Optional[ReportPayload] = None
        self.started = time.time()
        self.finished: Optional[float] = None

    def run(self) -> None:
        # Imported here: cli imports this module for `karnak ui`, and the reverse import
        # at module load would be circular.
        from .cli import CliError, code_payload

        config = Config(
            root=self.path,
            offline=not self.online,
            include_tests=self.include_tests,
            fail_on=None,
        )
        try:
            self.payload = code_payload(
                config, self.path, stderr=io.StringIO(), progress=self._progress
            )
            self.state = "done"
        except CliError as exc:
            self.error, self.state = str(exc), "error"
        except Exception as exc:  # noqa: BLE001 - the page must hear about any failure
            self.error, self.state = f"The scan crashed: {type(exc).__name__}: {exc}", "error"
        finally:
            self.finished = time.time()

    def _progress(self, name: str) -> None:
        # The file modules share one pass and report as e.g. "patterns+secrets".
        if "secrets" in name or "patterns" in name:
            self.stage = "Reading files for secrets and risky code"
        elif name == "deps":
            self.stage = "Checking dependencies for known vulnerabilities"
        else:
            self.stage = f"Running {name}"

    def status(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "id": self.id,
            "state": self.state,
            "stage": self.stage,
            "path": str(self.path),
            "project": self.path.name or str(self.path),
            "elapsed": round((self.finished or time.time()) - self.started, 1),
        }
        if self.error:
            out["error"] = self.error
        if self.payload is not None:
            counts = self.payload.severity_counts_by_label()
            out["summary"] = {
                "total": self.payload.total_findings,
                "counts": counts,
                "serious": counts.get("critical", 0) + counts.get("high", 0),
                "incomplete": self.payload.scan_incomplete,
            }
        return out


class App:
    """Server-wide state: the token, the current job, and the page's script nonce."""

    def __init__(self, start_dir: Path) -> None:
        self.token = secrets.token_urlsafe(24)
        self.start_dir = start_dir
        self.job: Optional[Job] = None
        self.lock = threading.Lock()
        self.port = 0
        self.last_seen = time.monotonic()
        self.stopping = False
        # Set by make_server: stops the server from any thread, including a handler's.
        self.request_stop = lambda: None

    def busy(self) -> bool:
        return self.job is not None and self.job.state == "running"

    def start_scan(self, path: Path, *, online: bool, include_tests: bool) -> Job:
        with self.lock:
            if self.job is not None and self.job.state == "running":
                raise RuntimeError("A scan is already running. Wait for it to finish.")
            job = Job(path, online=online, include_tests=include_tests)
            self.job = job
        threading.Thread(target=job.run, name="recon-scan", daemon=True).start()
        return job


def list_dirs(raw: str, default: Path) -> Dict[str, Any]:
    """One folder's visible subfolders, for the picker. Hidden folders are left out."""
    path = Path(raw).expanduser() if raw else default
    try:
        path = path.resolve()
    except OSError:
        pass
    if not path.is_dir():
        raise FileNotFoundError(f"Not a folder: {path}")
    dirs: List[Dict[str, str]] = []
    truncated = False
    try:
        entries = sorted(os.scandir(path), key=lambda e: e.name.lower())
    except PermissionError as exc:
        raise PermissionError(f"No permission to open {path}") from exc
    for entry in entries:
        if entry.name.startswith("."):
            continue
        try:
            if not entry.is_dir():
                continue
        except OSError:
            continue
        if len(dirs) >= MAX_LISTED_DIRS:
            truncated = True
            break
        dirs.append({"name": entry.name, "path": str(Path(entry.path))})
    parent = path.parent if path.parent != path else None
    return {
        "path": str(path),
        "name": path.name or str(path),
        "parent": str(parent) if parent else None,
        "home": str(Path.home()),
        "is_project": any((path / marker).exists() for marker in (".git", "package.json", "pyproject.toml", "requirements.txt", "go.mod", "pom.xml", "Gemfile", "composer.json", "Cargo.toml")),
        "dirs": dirs,
        "truncated": truncated,
    }


class Handler(BaseHTTPRequestHandler):
    server_version = f"karnak-ui/{__version__}"
    app: App  # set on the subclass made in serve()

    def log_message(self, *args: Any) -> None:  # noqa: D102 - keep the terminal quiet
        return

    # --- gatekeeping -----------------------------------------------------------------

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").lower()
        return host in (f"127.0.0.1:{self.app.port}", f"localhost:{self.app.port}")

    def _token_ok(self, query: Dict[str, List[str]]) -> bool:
        given = self.headers.get("X-Recon-Token") or (query.get("t") or [""])[0]
        return hmac.compare_digest(given.encode(), self.app.token.encode())

    def _origin_ok(self) -> bool:
        origin = self.headers.get("Origin")
        if origin is None:
            return True
        return origin.lower() in (
            f"http://127.0.0.1:{self.app.port}",
            f"http://localhost:{self.app.port}",
        )

    def _gate(self, query: Dict[str, List[str]]) -> bool:
        ok = self._gate_checks(query)
        if ok:
            self.app.last_seen = time.monotonic()
        return ok

    def _gate_checks(self, query: Dict[str, List[str]]) -> bool:
        if not self._host_ok():
            self._send(403, b"Forbidden: unexpected Host header.\n", "text/plain")
            return False
        if not self._token_ok(query):
            self._send(
                403,
                b"<!DOCTYPE html><meta charset=utf-8><title>Karnak</title>"
                b"<p style='font:16px sans-serif;margin:40px'>This page needs the link "
                b"printed in the terminal where you started <code>karnak ui</code>.</p>",
                "text/html; charset=utf-8",
            )
            return False
        return True

    # --- responses -------------------------------------------------------------------

    def _send(
        self,
        status: int,
        body: bytes,
        content_type: str,
        *,
        csp: str = "default-src 'none'; frame-ancestors 'none'",
        extra: Optional[Dict[str, str]] = None,
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", csp)
        for name, value in (extra or {}).items():
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, data: Dict[str, Any]) -> None:
        self._send(status, json.dumps(data).encode(), "application/json")

    # --- routes ----------------------------------------------------------------------

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler's naming
        url = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(url.query)
        if not self._gate(query):
            return
        route = url.path
        if route == "/":
            nonce = secrets.token_urlsafe(16)
            page = (
                _PAGE.replace("{{NONCE}}", nonce)
                .replace("{{VERSION}}", __version__)
                .replace("{{LOGO}}", brand.logo_svg())
                .replace("{{BG_JS}}", brand.BACKGROUND_JS)
            )
            self._send(
                200,
                page.encode(),
                "text/html; charset=utf-8",
                csp=(
                    f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; "
                    f"connect-src 'self'; frame-src 'self'; img-src data:; frame-ancestors 'none'"
                ),
            )
        elif route == "/api/dirs":
            try:
                self._json(200, list_dirs((query.get("path") or [""])[0], self.app.start_dir))
            except (FileNotFoundError, PermissionError) as exc:
                self._json(400, {"error": str(exc)})
        elif route == "/api/ping":
            self._json(200, {"ok": True})
        elif route == "/api/scan":
            job = self.app.job
            self._json(200, job.status() if job else {"state": "idle"})
        elif route in ("/report.html", "/report.json", "/report.sarif"):
            self._report(route, download="download" in query)
        else:
            self._json(404, {"error": "not found"})

    do_HEAD = do_GET

    def do_POST(self) -> None:  # noqa: N802
        url = urllib.parse.urlsplit(self.path)
        if not self._gate(urllib.parse.parse_qs(url.query)):
            return
        if not self._origin_ok():
            self._json(403, {"error": "cross-origin request refused"})
            return
        if (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/json":
            self._json(415, {"error": "expected application/json"})
            return
        if url.path == "/api/quit":
            self._json(200, {"stopping": True})
            self.app.stopping = True
            self.app.request_stop()
            return
        if url.path != "/api/scan":
            self._json(404, {"error": "not found"})
            return
        try:
            length = min(int(self.headers.get("Content-Length") or 0), 64 * 1024)
            body = json.loads(self.rfile.read(length) or b"{}")
            path = Path(str(body.get("path") or "")).expanduser().resolve()
        except (ValueError, OSError):
            self._json(400, {"error": "bad request"})
            return
        if not path.is_dir():
            self._json(400, {"error": f"Not a folder: {path}"})
            return
        try:
            job = self.app.start_scan(
                path,
                online=bool(body.get("online", True)),
                include_tests=bool(body.get("include_tests", False)),
            )
        except RuntimeError as exc:
            self._json(409, {"error": str(exc)})
            return
        self._json(202, job.status())

    def _report(self, route: str, *, download: bool) -> None:
        job = self.app.job
        if job is None or job.payload is None:
            self._json(404, {"error": "no finished scan yet"})
            return
        payload = job.payload
        ext = route.rsplit(".", 1)[-1]
        if ext == "html":
            body, ctype = html_report.render(payload), "text/html; charset=utf-8"
        elif ext == "json":
            body, ctype = json_out.render(payload), "application/json"
        else:
            body, ctype = sarif.render(payload), "application/sarif+json"
        extra: Dict[str, str] = {}
        if download:
            stamp = time.strftime("%Y%m%d", time.localtime(job.started))
            safe = "".join(c if c.isalnum() or c in "-_" else "-" for c in job.path.name) or "scan"
            extra["Content-Disposition"] = f'attachment; filename="recon-{safe}-{stamp}.{ext}"'
        # The report is framed by the app page, so frame-ancestors is 'self' here; its own
        # CSP already forbids scripts.
        self._send(
            200,
            body.encode(),
            ctype,
            csp="default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'",
            extra=extra,
        )


def make_server(start_dir: Path, port: int = 0) -> "tuple[ThreadingHTTPServer, App]":
    """Build (but do not start) the server. Loopback only, by construction."""
    app = App(start_dir)
    handler = type("BoundHandler", (Handler,), {"app": app})
    httpd = ThreadingHTTPServer(("127.0.0.1", port), handler)
    app.port = httpd.server_address[1]
    # shutdown() blocks until serve_forever() returns, so it must not run on the thread
    # that is serving the request asking for it.
    app.request_stop = lambda: threading.Thread(target=httpd.shutdown, daemon=True).start()
    return httpd, app


def watch_idle(app: App, timeout: float, *, interval: float = 5.0) -> threading.Thread:
    """Stop the server after `timeout` seconds with no request and no running scan.

    The page sends a heartbeat every 30 seconds while it is open, so this only fires
    once every tab is closed. A running scan keeps the server up however long it takes.
    """

    def loop() -> None:
        while not app.stopping:
            time.sleep(interval)
            if not app.busy() and time.monotonic() - app.last_seen > timeout:
                app.stopping = True
                app.request_stop()

    thread = threading.Thread(target=loop, name="karnak-idle", daemon=True)
    thread.start()
    return thread


def serve(
    start_dir: Path,
    *,
    port: int = 0,
    open_browser: bool = True,
    stream: Any = None,
    idle_timeout: Optional[float] = None,
    how_to_stop: str = "Press Ctrl+C to stop.",
) -> int:
    httpd, app = make_server(start_dir, port)
    url = f"http://127.0.0.1:{app.port}/?t={app.token}"
    out = stream
    if out is not None:
        # Flushed: under the double-click app stdout is often a pipe, not a terminal, and a
        # buffered link is a link the user never sees.
        print(f"Karnak is running at:\n\n    {url}\n", file=out, flush=True)
        print(f"It only accepts connections from this computer. {how_to_stop}", file=out, flush=True)
    if idle_timeout:
        watch_idle(app, idle_timeout)
    if open_browser:
        try:
            webbrowser.open(url)
        except webbrowser.Error:
            pass
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<title>Karnak</title>
<style>
:root { --bg:#0B0D10; --card:rgba(17,21,26,.82); --text:#E8EDF2; --muted:#A9B3BF; --line:#29313B; --accent:#3DDC97;
  --accent-text:#0B0D10; --hover:#161B22; --bad:#FFB3AB; --bad-bg:rgba(240,106,94,.14); --ok:#6FF0B5; --ok-bg:rgba(61,220,151,.12);
  --warn:#FFA24A; --warn-bg:rgba(255,162,74,.12);
  --display:"SF Pro Display","Segoe UI Variable Display","Segoe UI",Inter,Roboto,"Helvetica Neue",Arial,sans-serif; }
html { color-scheme: dark; }
#bg3d { position: fixed; inset: 0; width: 100%; height: 100%; z-index: 0; pointer-events: none; }
.scrim { position: fixed; inset: 0; z-index: 0; pointer-events: none; background: rgba(11,13,16,.62); }
main { position: relative; z-index: 1; }
.brand { display: inline-flex; align-items: center; gap: 12px; }
.brand svg { width: 28px; height: 28px; }
.brand h1 { font: 700 18px var(--display); letter-spacing: .32em; }
.card { -webkit-backdrop-filter: blur(10px); backdrop-filter: blur(10px); }
* { box-sizing: border-box; }
body { margin:0; background:var(--bg); color:var(--text);
  font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif; }
main { max-width: 920px; margin: 0 auto; padding: 28px 16px 64px; }
h1 { font-size: 24px; margin: 0; }
.lede { color: var(--muted); margin: 4px 0 24px; }
.card { background: var(--card); border: 1px solid var(--line); border-radius: 12px; padding: 18px; margin-bottom: 16px; }
.card h2 { font-size: 17px; margin: 0 0 12px; }
.crumb { display:flex; gap:8px; align-items:center; flex-wrap:wrap; margin-bottom: 10px; }
.crumb code { font: 13px ui-monospace,Menlo,Consolas,monospace; word-break: break-all; }
.list { border: 1px solid var(--line); border-radius: 8px; max-height: 300px; overflow-y: auto; }
.list button { display:block; width:100%; text-align:left; background:none; border:0; border-bottom:1px solid var(--line);
  padding: 9px 12px; color: var(--text); font: inherit; cursor: pointer; }
.list button:last-child { border-bottom: 0; }
.list button:hover, .list button:focus-visible { background: var(--hover); outline: none; }
.empty { padding: 12px; color: var(--muted); }
.row { display:flex; gap:8px; margin-top: 12px; flex-wrap: wrap; }
input[type=text] { flex: 1; min-width: 200px; padding: 9px 10px; border:1px solid var(--line); border-radius: 8px;
  background: var(--bg); color: var(--text); font: 14px ui-monospace,Menlo,Consolas,monospace; }
.btn { padding: 9px 14px; border-radius: 8px; border:1px solid var(--line); background: var(--card); color: var(--text);
  font: inherit; cursor: pointer; text-decoration: none; display:inline-block; }
.btn:hover { background: var(--hover); }
.btn.primary { background: var(--accent); color: var(--accent-text); border-color: var(--accent); font-weight: 600; }
.btn:disabled { opacity: .5; cursor: default; }
label.opt { display:flex; gap:10px; align-items:flex-start; margin: 8px 0; }
label.opt span small { display:block; color: var(--muted); }
.tag { font-size:12px; padding: 2px 8px; border-radius: 99px; background: var(--ok-bg); color: var(--ok); }
.status { display:flex; gap:12px; align-items:center; }
.spinner { width:22px; height:22px; border:3px solid var(--line); border-top-color: var(--accent); border-radius:50%;
  animation: spin 0.9s linear infinite; flex: none; }
@keyframes spin { to { transform: rotate(360deg); } }
.msg { padding: 12px 14px; border-radius: 8px; margin-top: 12px; }
.msg.error { background: var(--bad-bg); color: var(--bad); }
.summary strong { font-size: 18px; display:block; }
iframe { width:100%; border:1px solid var(--line); border-radius: 12px; background: var(--bg); min-height: 600px; }
[hidden] { display: none !important; }
.top { display:flex; justify-content:space-between; align-items:center; gap:12px; }
</style>
</head>
<body>
<canvas id="bg3d" data-intensity="0.55" aria-hidden="true"></canvas>
<div class="scrim" aria-hidden="true"></div>
<main>
<div class="top"><div class="brand">{{LOGO}}<h1>KARNAK</h1></div><button class="btn" id="quit" type="button">Quit</button></div>
<p class="lede">Find leaked passwords, API keys and risky code in a project folder. The scan runs on this
computer; your code is not uploaded anywhere.</p>

<section class="card" id="pick">
  <h2>1. Choose the project folder</h2>
  <div class="crumb"><button class="btn" id="up" type="button">↑ Up</button>
    <code id="here"></code> <span class="tag" id="proj" hidden>looks like a project</span></div>
  <div class="list" id="dirs" role="list"></div>
  <div class="row"><input type="text" id="typed" placeholder="…or paste a folder path" aria-label="Folder path">
    <button class="btn" id="go" type="button">Open</button></div>
  <div class="msg error" id="pickerr" hidden></div>
</section>

<section class="card" id="opts">
  <h2>2. Options</h2>
  <label class="opt"><input type="checkbox" id="online" checked>
    <span>Check dependencies for known vulnerabilities<small>Sends package names and versions (never your
    code) to the free OSV.dev database.</small></span></label>
  <label class="opt"><input type="checkbox" id="tests">
    <span>Include tests, docs and examples<small>Off by default: problems there are rarely reachable by an
    attacker, and they make the report much longer.</small></span></label>
  <div class="row"><button class="btn primary" id="scan" type="button">Scan this folder</button></div>
</section>

<section class="card" id="running" hidden>
  <div class="status"><div class="spinner"></div><div><b id="stage">Starting…</b><br>
    <span class="lede" id="elapsed"></span></div></div>
</section>

<section class="card" id="result" hidden>
  <div class="summary"><strong id="headline"></strong><span id="subline" class="lede"></span></div>
  <div class="row">
    <a class="btn primary" id="dl-html">Download report</a>
    <a class="btn" id="dl-json">JSON</a>
    <a class="btn" id="dl-sarif">SARIF</a>
    <button class="btn" id="again" type="button">Scan another folder</button>
  </div>
  <div class="msg error" id="scanerr" hidden></div>
</section>

<iframe id="report" title="Scan report" hidden></iframe>
<section class="card" id="stopped" hidden><h2>Karnak has stopped</h2>
  <p class="lede" style="margin:0">You can close this tab. Open Karnak again to run another scan.</p></section>
<p class="lede" style="margin-top:24px;font-size:13px">Karnak {{VERSION}} · runs locally, accepts
connections from this computer only.</p>
</main>
<script nonce="{{NONCE}}">{{BG_JS}}
(function () {
  "use strict";
  const token = new URLSearchParams(location.search).get("t") || "";
  const $ = (id) => document.getElementById(id);
  let current = null;
  let poller = null;

  function api(path, opts) {
    opts = opts || {};
    opts.headers = Object.assign({ "X-Recon-Token": token }, opts.headers || {});
    return fetch(path, opts).then((r) => r.json().then((data) => ({ ok: r.ok, data })));
  }
  function withToken(path, extra) {
    return path + "?t=" + encodeURIComponent(token) + (extra || "");
  }
  function show(id, on) { $(id).hidden = !on; }
  function plural(n, w) { return n + " " + w + (n === 1 ? "" : "s"); }

  function load(path) {
    show("pickerr", false);
    api("/api/dirs?path=" + encodeURIComponent(path || "")).then(({ ok, data }) => {
      if (!ok) { $("pickerr").textContent = data.error || "Could not open that folder."; show("pickerr", true); return; }
      current = data;
      $("here").textContent = data.path;
      $("typed").value = "";
      show("proj", data.is_project);
      $("up").disabled = !data.parent;
      const list = $("dirs");
      list.replaceChildren();
      if (!data.dirs.length) {
        const p = document.createElement("div");
        p.className = "empty"; p.textContent = "No subfolders. You can scan this folder.";
        list.appendChild(p);
      }
      data.dirs.forEach((d) => {
        const b = document.createElement("button");
        b.type = "button"; b.setAttribute("role", "listitem");
        b.textContent = "📁 " + d.name;
        b.addEventListener("click", () => load(d.path));
        list.appendChild(b);
      });
      if (data.truncated) {
        const p = document.createElement("div");
        p.className = "empty"; p.textContent = "Showing the first 500 folders. Paste a path to go elsewhere.";
        list.appendChild(p);
      }
      // The whole home folder is never what someone means, and it is slow and huge.
      const atHome = data.path === data.home;
      $("scan").disabled = atHome;
      $("scan").textContent = atHome ? "Open a project folder first" : "Scan “" + data.name + "”";
    });
  }

  function startScan() {
    if (!current || current.path === current.home) return;
    $("scan").disabled = true;
    show("result", false); show("report", false); show("scanerr", false);
    api("/api/scan", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ path: current.path, online: $("online").checked, include_tests: $("tests").checked }),
    }).then(({ ok, data }) => {
      if (!ok) { $("scan").disabled = false; $("scanerr").textContent = data.error; show("result", true); show("scanerr", true); return; }
      show("pick", false); show("opts", false); show("running", true);
      poll();
    });
  }

  function poll() {
    clearTimeout(poller);
    api("/api/scan").then(({ data }) => {
      if (data.state === "running") {
        $("stage").textContent = data.stage + "…";
        $("elapsed").textContent = "Scanning " + data.project + " · " + Math.round(data.elapsed) + "s";
        poller = setTimeout(poll, 700);
        return;
      }
      show("running", false); show("result", true); $("scan").disabled = false;
      if (data.state === "error") {
        $("headline").textContent = "The scan could not finish";
        $("subline").textContent = "";
        $("scanerr").textContent = data.error; show("scanerr", true);
        ["dl-html", "dl-json", "dl-sarif"].forEach((id) => show(id, false));
        return;
      }
      ["dl-html", "dl-json", "dl-sarif"].forEach((id) => show(id, true));
      const s = data.summary;
      $("headline").textContent = s.serious ? plural(s.serious, "serious issue") + " found"
        : s.total ? "No serious issues, " + plural(s.total, "smaller issue") + " to review"
        : s.incomplete ? "No issues found, but part of the scan did not run" : "No issues found";
      $("subline").textContent = data.project + " · " + plural(s.total, "issue") + " in total · " + Math.round(data.elapsed) + "s";
      $("dl-html").href = withToken("/report.html", "&download=1");
      $("dl-json").href = withToken("/report.json", "&download=1");
      $("dl-sarif").href = withToken("/report.sarif", "&download=1");
      const frame = $("report");
      frame.onload = () => {
        try { frame.style.height = (frame.contentDocument.documentElement.scrollHeight + 4) + "px"; } catch (e) {}
      };
      frame.src = withToken("/report.html", "&v=" + encodeURIComponent(data.id));
      show("report", true);
    });
  }

  $("up").addEventListener("click", () => { if (current && current.parent) load(current.parent); });
  $("go").addEventListener("click", () => load($("typed").value.trim()));
  $("typed").addEventListener("keydown", (e) => { if (e.key === "Enter") load($("typed").value.trim()); });
  $("scan").addEventListener("click", startScan);
  $("again").addEventListener("click", () => {
    show("result", false); show("report", false); show("pick", true); show("opts", true);
  });
  $("quit").addEventListener("click", () => {
    api("/api/quit", { method: "POST", headers: { "Content-Type": "application/json" }, body: "{}" })
      .catch(() => null)
      .then(() => {
        clearTimeout(poller); clearInterval(heartbeat);
        ["pick", "opts", "running", "result", "report", "quit"].forEach((id) => show(id, false));
        show("stopped", true);
      });
  });
  // Keeps an idle-timeout server (the double-click app) alive while this tab is open.
  const heartbeat = setInterval(() => { api("/api/ping").catch(() => null); }, 30000);
  load("");
  api("/api/scan").then(({ data }) => { if (data.state === "running") { show("pick", false); show("opts", false); show("running", true); poll(); } });
})();
</script>
</body>
</html>
"""
