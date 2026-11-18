"""`karnak web`: the hosted scanner. Paste a public GitHub repository, get the report.

This is the one part of Karnak that strangers can reach, so it is built like it:

* **Only public github.com repositories.** The input is parsed down to `owner/repo` and
  the clone URL is rebuilt from those two names, so no input can point the server at
  another host, an internal address, or its own disk. git itself is restricted to https
  (`core.git.clone_https`), and a private or missing repository fails without a prompt.
* **Bounded work.** A fixed pool of workers, a queue limit, a per-client hourly quota,
  a clone timeout and a size cap. A recent scan of the same repository is reused rather
  than repeated.
* **Nothing kept.** The clone is deleted the moment the scan finishes; the report lives
  in memory and expires after an hour. Findings are masked exactly as everywhere else.
* **Locked-down pages.** No cookies and no accounts, so there is nothing to steal; a
  per-response script nonce, `frame-ancestors`, no-referrer, nosniff; writes must be
  JSON from this origin; job ids are unguessable.

Standard library only, like the rest of Karnak, so the image is Python plus git.
"""

from __future__ import annotations

import io
import json
import os
import re
import secrets
import shutil
import tempfile
import threading
import time
import urllib.parse
from collections import deque
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Deque, Dict, Optional, Tuple

from .. import __version__
from ..core.context import Config
from ..core.git import GitError, clone_https
from ..report import ReportPayload, json_out, sarif
from ..report import html as html_report
from . import brand

# GitHub's own rules: owners are 1-39 alphanumerics or single hyphens; repo names are
# letters, digits, '.', '-', '_'. Anything else is refused before git ever runs.
_OWNER = r"[A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38}"
_NAME = r"[A-Za-z0-9._-]{1,100}"
_REPO_INPUT = re.compile(
    rf"^\s*(?:(?:https?://)?(?:www\.)?github\.com/)?({_OWNER})/({_NAME}?)(?:\.git)?/?\s*$"
)
DOWNLOAD_BASE = "https://github.com/celestial-zenny/Karnak/releases/latest/download"
SOURCE_URL = "https://github.com/celestial-zenny/Karnak"


def parse_repo(text: str) -> Tuple[str, str]:
    """`owner/repo`, `github.com/owner/repo` or its https URL -> (owner, repo)."""
    m = _REPO_INPUT.match(text or "")
    if not m or m.group(2) in (".", ".."):
        raise ValueError("Enter a public GitHub repository, like github.com/owner/repo.")
    return m.group(1), m.group(2)


@dataclass
class Settings:
    workers: int = 2
    max_queue: int = 20
    per_client_per_hour: int = 10
    clone_depth: int = 50
    clone_timeout: float = 90.0
    max_repo_bytes: int = 300 * 1024 * 1024
    report_ttl: float = 3600.0
    reuse_window: float = 600.0
    max_jobs: int = 500
    offline: bool = False
    trust_client_ip_header: Optional[str] = None  # e.g. "Fly-Client-IP" behind Fly.io
    hsts: bool = False
    workdir: Optional[str] = None

    @classmethod
    def from_env(cls, env: Optional[Dict[str, str]] = None) -> "Settings":
        e = os.environ if env is None else env
        s = cls()
        s.workers = int(e.get("KARNAK_WORKERS", s.workers))
        s.max_queue = int(e.get("KARNAK_MAX_QUEUE", s.max_queue))
        s.per_client_per_hour = int(e.get("KARNAK_SCANS_PER_HOUR", s.per_client_per_hour))
        s.clone_depth = int(e.get("KARNAK_CLONE_DEPTH", s.clone_depth))
        s.max_repo_bytes = int(e.get("KARNAK_MAX_REPO_MB", s.max_repo_bytes // (1024 * 1024))) * 1024 * 1024
        s.offline = e.get("KARNAK_OFFLINE", "") == "1"
        s.trust_client_ip_header = e.get("KARNAK_CLIENT_IP_HEADER") or None
        s.hsts = e.get("KARNAK_HSTS", "") == "1"
        s.workdir = e.get("KARNAK_WORKDIR") or None
        return s


@dataclass
class WebJob:
    owner: str
    repo: str
    id: str = field(default_factory=lambda: secrets.token_urlsafe(12))
    state: str = "queued"  # queued | cloning | scanning | done | error
    stage: str = "Waiting for a free scanner"
    error: Optional[str] = None
    payload: Optional[ReportPayload] = None
    created: float = field(default_factory=time.time)
    finished: Optional[float] = None

    @property
    def slug(self) -> str:
        return f"{self.owner}/{self.repo}"

    def progress(self, name: str) -> None:
        if "secrets" in name or "patterns" in name or "artifacts" in name or "cicd" in name:
            self.stage = "Reading the code for secrets and risky patterns"
        elif name == "deps":
            self.stage = "Checking dependencies for known vulnerabilities"
        elif name == "githist":
            self.stage = "Searching git history for deleted secrets"

    def status(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {
            "id": self.id,
            "repo": self.slug,
            "state": self.state,
            "stage": self.stage,
            "elapsed": round((self.finished or time.time()) - self.created, 1),
        }
        if self.error:
            out["error"] = self.error
        if self.payload is not None:
            counts = self.payload.severity_counts_by_label()
            out["summary"] = {
                "total": self.payload.total_findings,
                "counts": counts,
                "serious": counts.get("critical", 0) + counts.get("high", 0),
            }
        return out


class QuotaError(Exception):
    """Too many scans from one client, or the queue is full. Carries an HTTP status."""

    def __init__(self, status: int, message: str) -> None:
        super().__init__(message)
        self.status = status


def _dir_size(root: Path, limit: int) -> int:
    """Total bytes under root, stopping early once past `limit`."""
    total = 0
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for name in filenames:
            try:
                total += (Path(dirpath) / name).lstat().st_size
            except OSError:
                continue
            if total > limit:
                return total
    return total


def _default_scan(job: WebJob, root: Path, settings: Settings) -> ReportPayload:
    from ..cli import code_payload  # deferred: cli imports a lot, and imports web lazily

    config = Config(
        root=root,
        offline=settings.offline,
        fail_on=None,
        history_depth=settings.clone_depth,
    )
    return code_payload(config, root, stderr=io.StringIO(), progress=job.progress)


class WebApp:
    """Job bookkeeping, quotas and the worker pool. The HTTP layer is in Handler."""

    def __init__(
        self,
        settings: Optional[Settings] = None,
        *,
        clone: Callable[..., None] = clone_https,
        scan: Callable[[WebJob, Path, Settings], ReportPayload] = _default_scan,
    ) -> None:
        self.settings = settings or Settings()
        self._clone = clone
        self._scan = scan
        self.jobs: Dict[str, WebJob] = {}
        self._by_repo: Dict[str, str] = {}
        self._hits: Dict[str, Deque[float]] = {}
        self._lock = threading.Lock()
        self._pool = ThreadPoolExecutor(max_workers=max(1, self.settings.workers), thread_name_prefix="karnak-web")

    # --- quotas and lookup -----------------------------------------------------------

    def _purge(self, now: float) -> None:
        ttl = self.settings.report_ttl
        for job_id in [j for j, job in self.jobs.items() if job.finished and now - job.finished > ttl]:
            job = self.jobs.pop(job_id)
            if self._by_repo.get(job.slug.lower()) == job_id:
                del self._by_repo[job.slug.lower()]

    def get(self, job_id: str) -> Optional[WebJob]:
        with self._lock:
            self._purge(time.time())
            return self.jobs.get(job_id)

    def submit(self, owner: str, repo: str, client: str) -> WebJob:
        now = time.time()
        key = f"{owner}/{repo}".lower()
        with self._lock:
            self._purge(now)
            recent = self.jobs.get(self._by_repo.get(key, ""))
            if recent and recent.state != "error" and now - recent.created < self.settings.reuse_window:
                return recent  # same repository scanned moments ago: share the result
            hits = self._hits.setdefault(client, deque())
            while hits and now - hits[0] > 3600:
                hits.popleft()
            if len(hits) >= self.settings.per_client_per_hour:
                raise QuotaError(429, "You have reached the hourly scan limit. Please try again later.")
            active = sum(1 for j in self.jobs.values() if j.state in ("queued", "cloning", "scanning"))
            if active >= self.settings.max_queue:
                raise QuotaError(503, "Karnak is busy right now. Please try again in a few minutes.")
            if len(self.jobs) >= self.settings.max_jobs:
                raise QuotaError(503, "Karnak is busy right now. Please try again in a few minutes.")
            hits.append(now)
            job = WebJob(owner=owner, repo=repo)
            self.jobs[job.id] = job
            self._by_repo[key] = job.id
        self._pool.submit(self._run, job)
        return job

    # --- the work --------------------------------------------------------------------

    def _run(self, job: WebJob) -> None:
        s = self.settings
        parent = Path(tempfile.mkdtemp(prefix="karnak-web-", dir=s.workdir))
        root = parent / job.repo  # the report names the project after its folder
        try:
            job.state, job.stage = "cloning", f"Downloading {job.slug} from GitHub"
            try:
                self._clone(f"https://github.com/{job.owner}/{job.repo}.git", root,
                            depth=s.clone_depth, timeout=s.clone_timeout)
            except GitError as exc:
                text = str(exc)
                if "could not read Username" in text or "not found" in text.lower():
                    raise RuntimeError(
                        f"{job.slug} was not found on GitHub, or it is private. Karnak's online "
                        f"scanner can only read public repositories; for private code, use the "
                        f"desktop app."
                    ) from exc
                if "longer than" in text:
                    raise RuntimeError(
                        f"{job.slug} took too long to download. It may be very large; the desktop "
                        f"app can scan it on your own computer."
                    ) from exc
                raise RuntimeError(f"GitHub refused the download ({text}).") from exc
            if _dir_size(root, s.max_repo_bytes) > s.max_repo_bytes:
                raise RuntimeError(
                    f"{job.slug} is larger than {s.max_repo_bytes // (1024 * 1024)} MB, the online "
                    f"limit. The desktop app has no such limit."
                )
            job.state, job.stage = "scanning", "Reading the code for secrets and risky patterns"
            job.payload = self._scan(job, root, s)
            job.state, job.stage = "done", "Done"
        except RuntimeError as exc:
            job.state, job.error = "error", str(exc)
        except Exception as exc:  # noqa: BLE001 - a scan must never take the server down
            job.state, job.error = "error", f"The scan failed unexpectedly ({type(exc).__name__})."
        finally:
            job.finished = time.time()
            shutil.rmtree(parent, ignore_errors=True)

    def report(self, job: WebJob, ext: str) -> Tuple[str, str]:
        assert job.payload is not None
        if ext == "html":
            return html_report.render(job.payload, title=f"Security scan: {job.slug}"), "text/html; charset=utf-8"
        if ext == "json":
            return json_out.render(job.payload), "application/json"
        return sarif.render(job.payload), "application/sarif+json"


# --------------------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------------------


class Handler(BaseHTTPRequestHandler):
    server_version = "karnak-web"
    sys_version = ""
    app: WebApp  # set on the subclass made in make_server()

    def log_message(self, fmt: str, *args: Any) -> None:  # noqa: D102 - no IPs or repos in logs
        return

    def _client(self) -> str:
        header = self.app.settings.trust_client_ip_header
        if header and self.headers.get(header):
            return self.headers[header].split(",")[0].strip()
        return self.client_address[0]

    def _send(self, status: int, body: bytes, ctype: str, *, csp: str, extra: Optional[Dict[str, str]] = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Content-Security-Policy", csp)
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        self.send_header("Cache-Control", "no-store")
        if self.app.settings.hsts:
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, status: int, data: Dict[str, Any]) -> None:
        self._send(status, json.dumps(data).encode(), "application/json", csp="default-src 'none'; frame-ancestors 'none'")

    def _page(self, status: int, html: str, nonce: str) -> None:
        self._send(
            status, html.encode(), "text/html; charset=utf-8",
            csp=(f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'unsafe-inline'; "
                 f"img-src data:; connect-src 'self'; frame-src 'self'; form-action 'self'; "
                 f"base-uri 'none'; frame-ancestors 'none'"),
        )

    def do_GET(self) -> None:  # noqa: N802
        path = urllib.parse.urlsplit(self.path).path
        query = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        if path == "/":
            nonce = secrets.token_urlsafe(16)
            self._page(200, landing_page(nonce), nonce)
            return
        if path == "/healthz":
            self._json(200, {"ok": True, "version": __version__})
            return
        m = re.match(r"^/s/([A-Za-z0-9_-]{16})$", path)
        if m:
            job = self.app.get(m.group(1))
            nonce = secrets.token_urlsafe(16)
            if job is None:
                self._page(404, not_found_page(nonce), nonce)
            else:
                self._page(200, scan_page(job.id, job.slug, nonce), nonce)
            return
        m = re.match(r"^/api/scans/([A-Za-z0-9_-]{16})$", path)
        if m:
            job = self.app.get(m.group(1))
            self._json(200, job.status()) if job else self._json(404, {"error": "This scan has expired or never existed."})
            return
        m = re.match(r"^/s/([A-Za-z0-9_-]{16})/report\.(html|json|sarif)$", path)
        if m:
            job = self.app.get(m.group(1))
            if job is None or job.payload is None:
                self._json(404, {"error": "No finished report here."})
                return
            body, ctype = self.app.report(job, m.group(2))
            extra = {}
            if "download" in query:
                safe = re.sub(r"[^A-Za-z0-9._-]", "-", f"{job.owner}-{job.repo}")
                extra["Content-Disposition"] = f'attachment; filename="karnak-{safe}.{m.group(2)}"'
            self._send(200, body.encode(), ctype,
                       csp="default-src 'none'; style-src 'unsafe-inline'; img-src data:; frame-ancestors 'self'",
                       extra=extra)
            return
        nonce = secrets.token_urlsafe(16)
        self._page(404, not_found_page(nonce), nonce)

    do_HEAD = do_GET

    def do_POST(self) -> None:  # noqa: N802
        if urllib.parse.urlsplit(self.path).path != "/api/scans":
            self._json(404, {"error": "not found"})
            return
        origin = self.headers.get("Origin")
        host = self.headers.get("Host", "")
        if origin is not None and urllib.parse.urlsplit(origin).netloc.lower() != host.lower():
            self._json(403, {"error": "Cross-origin requests are not accepted."})
            return
        if (self.headers.get("Content-Type") or "").split(";")[0].strip() != "application/json":
            self._json(415, {"error": "Expected JSON."})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if length > 4096:
                raise ValueError
            body = json.loads(self.rfile.read(length) or b"{}")
            owner, repo = parse_repo(str(body.get("repo", "")))
        except ValueError as exc:
            message = str(exc) if str(exc) else "Bad request."
            self._json(400, {"error": message})
            return
        try:
            job = self.app.submit(owner, repo, self._client())
        except QuotaError as exc:
            self._json(exc.status, {"error": str(exc)})
            return
        self._json(202, {"id": job.id, "url": f"/s/{job.id}", **job.status()})


def make_server(host: str, port: int, app: Optional[WebApp] = None) -> Tuple[ThreadingHTTPServer, WebApp]:
    app = app or WebApp(Settings.from_env())
    handler = type("BoundWebHandler", (Handler,), {"app": app})
    httpd = ThreadingHTTPServer((host, port), handler)
    httpd.daemon_threads = True
    return httpd, app


def serve(host: str = "127.0.0.1", port: int = 8080, *, stream: Any = None) -> int:
    httpd, _ = make_server(host, port)
    if stream is not None:
        print(f"Karnak web is listening on http://{host}:{httpd.server_address[1]}/", file=stream, flush=True)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0


# --------------------------------------------------------------------------------------
# Pages
# --------------------------------------------------------------------------------------

_PAGE_CSS = brand.BASE_CSS + """
.hero { padding: 72px 0 56px; min-height: 68vh; display: grid; grid-template-columns: 1.1fr .9fr; gap: 48px; align-items: center; }
.hero h1 { font-size: clamp(40px, 6.4vw, 70px); margin: 14px 0 18px; }
.hero h1 em { font-style: normal; color: var(--jade); text-shadow: 0 0 34px rgba(61,220,151,.35); }
.lede { font-size: 19px; color: var(--bone-dim); max-width: 34em; margin: 0 0 28px; }
.scanform { display: flex; gap: 10px; flex-wrap: wrap; }
.scanform input { flex: 1 1 280px; }
.form-note { font-size: 14px; color: var(--bone-faint); margin-top: 10px; }
.columns { display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; }
.feature h3 { font-size: 20px; margin: 10px 0 6px; color: var(--bone); }
.feature p { margin: 0; color: var(--bone-dim); font-size: 15px; }
.glyph { width: 38px; height: 38px; border-radius: 9px; display: grid; place-items: center;
  background: var(--jade-glow); color: var(--jade); border: 1px solid var(--line); }
.section { padding: 32px 0; }
.section h2 { font-size: 32px; margin: 8px 0 22px; }
.split { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
.dl { display: flex; gap: 12px; flex-wrap: wrap; margin-top: 18px; }
ul.ticks { list-style: none; padding: 0; margin: 0; }
ul.ticks li { padding: 8px 0 8px 28px; position: relative; color: var(--bone-dim); }
ul.ticks li::before { content: ""; position: absolute; left: 4px; top: 16px; width: 10px; height: 10px;
  border-radius: 2px; background: var(--jade); transform: rotate(45deg); }
.status { display: flex; align-items: center; gap: 16px; }
.spinner { width: 26px; height: 26px; border-radius: 50%; border: 3px solid var(--line); border-top-color: var(--jade);
  animation: spin 1s linear infinite; flex: none; }
@keyframes spin { to { transform: rotate(360deg); } }
@media (prefers-reduced-motion: reduce) { .spinner { animation: none; } }
iframe.report { width: 100%; min-height: 70vh; border: 1px solid var(--line); border-radius: var(--radius);
  background: #f6f7f9; margin-top: 18px; }
.summary-line { font: 600 24px var(--display); margin: 4px 0 6px; }
@media (max-width: 820px) {
  .hero { grid-template-columns: 1fr; padding-top: 32px; }
  .hero { min-height: auto; padding-top: 52vw; }
  .columns, .split { grid-template-columns: 1fr; }
  .nav-links a.hide-sm { display: none; }
}
"""


def _frame(title: str, body: str, nonce: str, script: str = "", *, intensity: float = 1.0) -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="referrer" content="no-referrer">
<meta name="description" content="Every system has a flaw. Karnak finds leaked keys, risky code, committed secrets and vulnerable packages in a codebase, first.">
<title>{title}</title>
<link rel="icon" href="{brand.favicon_data_uri()}">
<style>{_PAGE_CSS}</style>
</head>
<body>
<canvas id="bg3d" data-intensity="{intensity}" aria-hidden="true"></canvas>
<div class="scrim{' full' if intensity < 1 else ''}" aria-hidden="true"></div>
<div class="wrap">
<nav class="nav">
  <a class="brand" href="/">{brand.logo_svg()}<span class="wordmark">KARNAK</span></a>
  <div class="nav-links"><a class="hide-sm" href="/#checks">What it checks</a><a href="/#download">Download</a><a href="{SOURCE_URL}">Source</a></div>
</nav>
{body}
<footer class="site">Karnak {__version__} · Fair Source (FSL-1.1, Apache 2.0 after two years) · <a href="{SOURCE_URL}">github.com/celestial-zenny/Karnak</a></footer>
</div>
<script nonce="{nonce}">{brand.BACKGROUND_JS}{script}</script>
</body>
</html>"""


def _icon(paths: str) -> str:
    """A 24px line icon in the brand gold. SVG, not a glyph: hieroglyph and symbol
    characters are missing from many system fonts and render as empty boxes."""
    return (
        '<svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" '
        'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'
        f"{paths}</svg>"
    )


_FEATURES = [
    (_icon('<circle cx="8" cy="15" r="4"/><path d="M11 12l9-9M17 6l3 3M14 9l2 2"/>'),
     "Leaked secrets", "API keys, tokens, passwords and private keys from 40+ providers, always shown masked."),
    (_icon('<path d="M3 12a9 9 0 1 0 3-6.7"/><path d="M3 4v4h4"/><path d="M12 7v5l3 2"/>'),
     "Deleted, not gone", "Secrets removed from the code but still sitting in git history, where every clone has them."),
    (_icon('<path d="M8 6l-6 6 6 6M16 6l6 6-6 6M14 4l-4 16"/>'),
     "Risky code", "Command injection, unsafe deserialisation, disabled TLS checks, SQL built from strings."),
    (_icon('<path d="M6 2h8l4 4v16H6z"/><path d="M14 2v4h4"/><path d="M9 13h6M9 17h4"/>'),
     "Committed files", ".env files, keystores, Terraform state, database dumps: files that should never be in a repo."),
    (_icon('<circle cx="5" cy="6" r="2"/><circle cx="5" cy="18" r="2"/><circle cx="19" cy="12" r="2"/><path d="M5 8v8M7 6h4a4 4 0 0 1 4 4v0a2 2 0 0 0 2 2M7 18h4a4 4 0 0 0 4-4"/>'),
     "Pipelines", "GitHub Actions that run attacker-controlled text, and Docker images running as root."),
    (_icon('<path d="M12 2l9 5v10l-9 5-9-5V7z"/><path d="M3 7l9 5 9-5M12 12v10"/>'),
     "Dependencies", "Packages with known vulnerabilities, checked against the free OSV.dev database."),
]


def landing_page(nonce: str) -> str:
    features = "".join(
        f'<div class="card feature"><div class="glyph" aria-hidden="true">{g}</div><h3>{t}</h3><p>{d}</p></div>'
        for g, t, d in _FEATURES
    )
    body = f"""
<header class="hero">
  <div>
    <div class="eyebrow">Security reconnaissance for code</div>
    <h1>Every system has a <em>flaw</em>.<br>Karnak finds it first.</h1>
    <p class="lede">Karnak reads a codebase the way an attacker would and finds the weak points: leaked keys,
    risky code, committed secrets, vulnerable packages. Then it tells you, in plain words, how to fix each one.</p>
    <form class="scanform" id="scanform" autocomplete="off">
      <input type="text" id="repo" name="repo" placeholder="github.com/owner/repository" aria-label="GitHub repository" required>
      <button class="btn jade" id="go" type="submit">Find the flaws</button>
    </form>
    <div class="notice" id="err" role="alert" hidden></div>
    <p class="form-note">Public GitHub repositories only. For private code, use the desktop app: nothing leaves your computer.</p>
  </div>
  <div aria-hidden="true"></div>
</header>
<div class="fault">{brand.fault_rule_svg()}</div>
<section class="section" id="checks">
  <div class="eyebrow">What it checks</div>
  <h2>Six ways code gives itself away</h2>
  <div class="columns">{features}</div>
</section>
<div class="fault">{brand.fault_rule_svg()}</div>
<section class="section split">
  <div class="card">
    <div class="eyebrow">Your code stays yours</div>
    <h2 style="font-size:26px;margin:8px 0 14px">Built to be trusted with secrets</h2>
    <ul class="ticks">
      <li>Credentials are never shown in full: only the first and last characters and the length.</li>
      <li>Online scans download a public repository, scan it, and delete it straight away. Reports expire after an hour.</li>
      <li>The desktop app runs entirely on your computer, with nothing uploaded.</li>
      <li>Source available: every check is in the code for anyone to read.</li>
    </ul>
  </div>
  <div class="card" id="download">
    <div class="eyebrow">Desktop app</div>
    <h2 style="font-size:26px;margin:8px 0 14px">Scan private code on your own machine</h2>
    <p class="muted" style="margin:0">One download, nothing to install. Pick a folder, press Scan, get a report you can send to a client.</p>
    <div class="dl">
      <a class="btn jade" href="{DOWNLOAD_BASE}/Karnak-windows.exe">Windows</a>
      <a class="btn" href="{DOWNLOAD_BASE}/Karnak-macos.zip">macOS</a>
      <a class="btn" href="{DOWNLOAD_BASE}/Karnak-linux.tar.gz">Linux</a>
    </div>
    <p class="form-note">Not yet code-signed: Windows asks you to confirm (More info, Run anyway); on a Mac, right-click and choose Open the first time.</p>
  </div>
</section>
"""
    script = """
(function () {
  "use strict";
  const form = document.getElementById("scanform"), err = document.getElementById("err"), go = document.getElementById("go");
  form.addEventListener("submit", function (e) {
    e.preventDefault();
    err.hidden = true; go.disabled = true; go.textContent = "Starting…";
    fetch("/api/scans", { method: "POST", headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ repo: document.getElementById("repo").value }) })
      .then(function (r) { return r.json().then(function (d) { return { ok: r.ok, d: d }; }); })
      .then(function (res) {
        if (res.ok) { location.href = res.d.url; return; }
        err.textContent = res.d.error || "Something went wrong."; err.hidden = false;
        go.disabled = false; go.textContent = "Find the flaws";
      })
      .catch(function () { err.textContent = "Could not reach Karnak. Check your connection."; err.hidden = false;
        go.disabled = false; go.textContent = "Find the flaws"; });
  });
})();
"""
    return _frame("Karnak · every system has a flaw", body, nonce, script)


def scan_page(job_id: str, slug: str, nonce: str) -> str:
    import html as _html

    body = f"""
<section class="section">
  <div class="eyebrow">Scan</div>
  <h2 style="font-size:30px;margin:8px 0 18px;word-break:break-all">{_html.escape(slug)}</h2>
  <div class="card" id="running">
    <div class="status"><div class="spinner" aria-hidden="true"></div>
      <div><strong id="stage">Starting…</strong><div class="faint" id="elapsed"></div></div></div>
  </div>
  <div class="card" id="done" hidden>
    <div class="summary-line" id="headline"></div>
    <div class="muted" id="subline"></div>
    <div class="dl">
      <a class="btn jade" href="/s/{job_id}/report.html?download=1">Download report</a>
      <a class="btn" href="/s/{job_id}/report.json?download=1">JSON</a>
      <a class="btn" href="/s/{job_id}/report.sarif?download=1">SARIF</a>
      <a class="btn" href="/">Scan another</a>
    </div>
  </div>
  <div class="notice" id="failed" role="alert" hidden></div>
  <iframe class="report" id="report" title="Scan report" hidden></iframe>
</section>
"""
    script = f"""
(function () {{
  "use strict";
  const id = {json.dumps(job_id)}, $ = function (x) {{ return document.getElementById(x); }};
  function plural(n, w) {{ return n + " " + w + (n === 1 ? "" : "s"); }}
  function poll() {{
    fetch("/api/scans/" + id).then(function (r) {{ return r.json(); }}).then(function (d) {{
      if (d.state === "queued" || d.state === "cloning" || d.state === "scanning") {{
        $("stage").textContent = d.stage + "…";
        $("elapsed").textContent = Math.round(d.elapsed) + " seconds";
        setTimeout(poll, 1000); return;
      }}
      $("running").hidden = true;
      if (d.state !== "done") {{ $("failed").textContent = d.error || "This scan has expired."; $("failed").hidden = false; return; }}
      const s = d.summary;
      $("headline").textContent = s.serious ? plural(s.serious, "serious issue") + " found"
        : s.total ? "No serious issues, " + plural(s.total, "smaller issue") + " to review" : "No issues found";
      $("subline").textContent = plural(s.total, "issue") + " in total · scanned in " + Math.round(d.elapsed) + "s · this report expires in an hour";
      $("done").hidden = false;
      const f = $("report");
      f.onload = function () {{ try {{ f.style.height = (f.contentDocument.documentElement.scrollHeight + 4) + "px"; }} catch (e) {{}} }};
      f.src = "/s/" + id + "/report.html"; f.hidden = false;
    }}).catch(function () {{ setTimeout(poll, 3000); }});
  }}
  poll();
}})();
"""
    return _frame(f"Karnak · {_html.escape(slug)}", body, nonce, script, intensity=0.4)


def not_found_page(nonce: str) -> str:
    body = """
<section class="section" style="text-align:center;padding:80px 0">
  <div class="eyebrow">Not found</div>
  <h2 style="font-size:32px;margin:10px 0">Nothing here, or it has expired</h2>
  <p class="muted">Reports are kept for an hour and then deleted.</p>
  <p><a class="btn jade" href="/">Scan a repository</a></p>
</section>"""
    return _frame("Karnak · not found", body, nonce, intensity=0.7)
