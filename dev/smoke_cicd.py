#!/usr/bin/env python3
"""The cicd module, through the real CLI, on generated workflows and Dockerfiles.

What it asserts:
  * untrusted event text in a run: or script: body is script injection, critical when the
    workflow runs on a privileged trigger, high otherwise; the same text passed through
    env:, or in a line after the block ends, is not
  * pull_request_target plus a checkout of the PR head is a pwn request
  * a third-party action on a tag or branch is reported once per action however many
    workflows use it, branches rated higher; SHA pins and actions/* are not
  * write-all permissions and ACTIONS_ALLOW_UNSECURE_COMMANDS are reported
  * a Dockerfile's final stage running as root, an unpinned base, ADD of a URL, and a
    secret in ENV/ARG are reported, the secret masked; ARG without a value, a hardened
    Dockerfile and a .devcontainer image are not

Run:  python3 dev/smoke_cicd.py
Exit: 0 if every assertion holds, 1 otherwise.
"""

from __future__ import annotations

import io
import json
import sys
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import List, Set, Tuple

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from karnak_scan.cli import main as cli_main  # noqa: E402

# Assembled at runtime so no token-shaped literal sits in this source.
BAKED = "npm_" + "smokeBakedValue12345"

FIXTURE = {
    ".github/workflows/triage.yml": """
name: triage
on:
  pull_request_target:
    types: [opened]
  issues:
permissions: write-all
jobs:
  greet:
    runs-on: ubuntu-latest
    env:
      ACTIONS_ALLOW_UNSECURE_COMMANDS: true
      SAFE_TITLE: ${{ github.event.issue.title }}
    steps:
      - uses: actions/checkout@v4
        with:
          ref: ${{ github.event.pull_request.head.sha }}
      - uses: tj-actions/changed-files@v45
      - uses: pinned/action@0123456789abcdef0123456789abcdef01234567
      - run: echo "Thanks for ${{ github.event.issue.title }}"
      - name: safe
        run: echo "Thanks for $SAFE_TITLE in ${{ github.repository }}"
      - uses: actions/github-script@v7
        with:
          script: |
            const body = `${{ github.event.comment.body }}`
      - name: after the block
        env:
          BRANCH: ${{ github.head_ref }}
""",
    ".github/workflows/ci.yml": """
name: ci
on: [push, pull_request]
jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: tj-actions/changed-files@v45
      - uses: someone/setup-tool@main
      - run: >
          echo building ${{ github.event.pull_request.head.ref }}
""",
    "Dockerfile": f"""
FROM node AS build
ENV NPM_TOKEN={BAKED} \\
    NODE_ENV=production
ARG API_KEY=sk_test_value_in_arg
ARG BUILD_SECRET
ADD https://example.com/tool.tar.gz /tmp/
FROM node:20-slim
COPY --from=build /app /app
""",
    "services/api/Dockerfile": """
FROM python:3.12-slim@sha256:0000000000000000000000000000000000000000000000000000000000000000
RUN useradd -r app
ADD --checksum=sha256:abc https://example.com/x.tgz /tmp/
USER app
""",
    ".devcontainer/Dockerfile": """
FROM mcr.microsoft.com/devcontainers/python:3.12
""",
}

failures: List[str] = []


def check(ok: bool, message: str) -> None:
    if not ok:
        failures.append(message)


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "project"
        for rel, body in FIXTURE.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body.lstrip("\n"), encoding="utf-8")
        out = Path(tmp) / "report.json"
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            code = cli_main(["code", str(root), "--module", "cicd", "--quiet", "--no-fail", "--json", str(out)])
        check(code == 0, f"the CLI exited {code}")
        report = json.loads(out.read_text())

    findings = report["findings"]
    got: Set[Tuple[str, str, int]] = {(f["rule_id"], f["path"], f.get("line") or 0) for f in findings}
    for f in sorted(findings, key=lambda x: (x["path"], x.get("line") or 0)):
        print(f"    {f['path']}:{f.get('line')}  {f['rule_id']}  [{f['severity']}]")

    def has(rule: str, path: str, line: int) -> bool:
        return (rule, path, line) in got

    wf, ci = ".github/workflows/triage.yml", ".github/workflows/ci.yml"
    check(has("cicd.gha.script-injection", wf, 19), "issue title in run: not reported")
    check(has("cicd.gha.script-injection", wf, 25), "comment body in github-script script: not reported")
    check(has("cicd.gha.script-injection", ci, 10), "head ref in a folded run: > block not reported")
    check(not any(r == "cicd.gha.script-injection" and p == wf and l in (12, 21, 28) for r, p, l in got),
          "untrusted text passed via env:, or after the block ended, was reported")
    sev = {(f["path"], f.get("line")): f["severity"] for f in findings if f["rule_id"] == "cicd.gha.script-injection"}
    check(sev.get((wf, 19)) == "critical", "injection on a pull_request_target/issues workflow is not critical")
    check(sev.get((ci, 10)) == "high", "injection on a push/pull_request workflow is not high")
    check(has("cicd.gha.pwn-request", wf, 16), "pull_request_target checking out the PR head not reported")
    check(has("cicd.gha.write-all", wf, 6), "permissions: write-all not reported")
    check(has("cicd.gha.unsecure-commands", wf, 11), "ACTIONS_ALLOW_UNSECURE_COMMANDS not reported")

    unpinned = [f for f in findings if f["rule_id"] == "cicd.gha.unpinned-action"]
    check(len(unpinned) == 1, f"tj-actions in two workflows should be one finding, got {len(unpinned)}")
    if unpinned:
        check(unpinned[0]["extra"].get("occurrences") == 2, "the aggregated finding does not count both uses")
    check(any(f["rule_id"] == "cicd.gha.branch-pinned-action" and "someone/setup-tool" in f["message"] for f in findings),
          "an action on @main is not reported as branch-pinned")
    check(not any("pinned/action" in f["message"] or "actions/checkout" in f["message"] for f in findings),
          "a SHA-pinned or actions/* action was reported")

    check(has("cicd.docker.unpinned-base", "Dockerfile", 1), "FROM node (no tag) not reported")
    check(has("cicd.docker.secret-in-image", "Dockerfile", 2), "ENV NPM_TOKEN=... not reported")
    check(has("cicd.docker.secret-in-image", "Dockerfile", 4), "ARG API_KEY=... not reported")
    check(not has("cicd.docker.secret-in-image", "Dockerfile", 5), "ARG without a value was reported")
    check(has("cicd.docker.add-remote-url", "Dockerfile", 6), "ADD of a URL not reported")
    check(has("cicd.docker.runs-as-root", "Dockerfile", 7), "a final stage without USER not reported")
    check(not any(p in ("services/api/Dockerfile", ".devcontainer/Dockerfile") for _, p, _ in got),
          "the hardened or the devcontainer Dockerfile was reported")
    blob = json.dumps(report)
    check(BAKED not in blob and "sk_test_value_in_arg" not in blob, "a baked secret was printed in full")

    print()
    if failures:
        for problem in failures:
            print(f"FAIL: {problem}")
        return 1
    print(
        "PASS: script injection (critical on privileged triggers, not via env:), pwn request, "
        "actions aggregated per reference with branches rated higher, write-all, unsecure "
        "commands; Dockerfile root, unpinned base, ADD URL and masked baked secrets; hardened "
        "and devcontainer images silent"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
