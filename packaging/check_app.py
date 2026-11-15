#!/usr/bin/env python3
"""Smoke-test a built Karnak app binary the way a user would use it.

  python packaging/check_app.py dist/Karnak            # Linux
  python packaging/check_app.py dist/Karnak.exe        # Windows
  python packaging/check_app.py dist/Karnak.app/Contents/MacOS/Karnak

Checks, with nothing but the binary (stdlib only, so CI can run it before installing
anything): it reports its version; it scans a project and finds a planted key, which
proves the rule packs were bundled; and launched with no arguments, as a double-click
does, it prints its link, serves the page, and exits when Quit is pressed.
"""

from __future__ import annotations

import http.client
import json
import os
import re
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path

AWS_KEY = "AKIAIOSFODNN7EXAMPLE"  # AWS's own documented example value


def fail(message: str) -> None:
    print(f"FAIL: {message}")
    sys.exit(1)


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    binary = str(Path(sys.argv[1]).resolve())

    out = subprocess.run([binary, "--version"], capture_output=True, text=True, timeout=120)
    if out.returncode != 0 or "karnak" not in out.stdout.lower():
        fail(f"--version: exit {out.returncode}: {out.stdout!r} {out.stderr!r}")
    print(f"version:     {out.stdout.strip()}")

    with tempfile.TemporaryDirectory() as tmp:
        home = Path(tmp) / "home"
        project = home / "projects" / "demo"
        project.mkdir(parents=True)
        (project / "settings.py").write_text(f'AWS_ACCESS_KEY_ID = "{AWS_KEY}"\n', encoding="utf-8")
        report = Path(tmp) / "report.json"
        out = subprocess.run(
            [binary, "code", str(project), "--offline", "--quiet", "--no-fail", "--json", str(report)],
            capture_output=True, text=True, timeout=300,
        )
        if out.returncode != 0 or not report.exists():
            fail(f"scan: exit {out.returncode}: {out.stderr[-500:]}")
        rules = [f["rule_id"] for f in json.loads(report.read_text())["findings"]]
        if "secret.aws.access-key-id" not in rules:
            fail(f"the bundled rules did not find the planted key: {rules}")
        if AWS_KEY in report.read_text():
            fail("the report printed the key in full")
        print(f"scan:        found {rules}")

        double_click(binary, home)
    print("\nPASS: version, bundled rules scan a project, double-click mode serves the page and quits")
    return 0


def double_click(binary: str, home: Path) -> None:
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home))
    proc = subprocess.Popen(
        [binary], env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, bufsize=1,
    )
    lines: list = []

    def reader() -> None:
        assert proc.stdout is not None
        for line in proc.stdout:
            lines.append(line)

    threading.Thread(target=reader, daemon=True).start()
    try:
        url = None
        deadline = time.time() + 60
        while time.time() < deadline and url is None:
            for line in list(lines):
                m = re.search(r"http://127\.0\.0\.1:(\d+)/\?t=([A-Za-z0-9_-]+)", line)
                if m:
                    url = m
            time.sleep(0.1)
        if url is None:
            fail(f"no link printed within 60s; output: {''.join(lines)[-500:]!r}")
        port, token = int(url.group(1)), url.group(2)

        def request(method: str, path: str, body: bytes = b"") -> int:
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            headers = {"X-Recon-Token": token, "Host": f"127.0.0.1:{port}"}
            if method == "POST":
                headers["Content-Type"] = "application/json"
            conn.request(method, path, body=body or None, headers=headers)
            status = conn.getresponse().status
            conn.close()
            return status

        if request("GET", f"/?t={token}") != 200:
            fail("the app page did not load")
        if request("GET", "/api/ping") != 200:
            fail("the heartbeat endpoint did not answer")
        if request("POST", "/api/quit", b"{}") != 200:
            fail("Quit was refused")
        try:
            proc.wait(timeout=20)
        except subprocess.TimeoutExpired:
            fail("the app was still running 20s after Quit")
        print(f"app:         link printed, page served on port {port}, exited {proc.returncode} after Quit")
    finally:
        if proc.poll() is None:
            proc.kill()


if __name__ == "__main__":
    sys.exit(main())
