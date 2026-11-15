#!/usr/bin/env python3
"""The artifacts module, through the real CLI, on throwaway git repositories.

What it asserts:
  * committed .env, keystore, Terraform state, .npmrc token, git credentials, shell
    history, database and backup files are reported; examples and ${VAR} references are not
  * a .env finding names the variables that have values and never prints a value
  * a key force-added past .gitignore (which the walker never reads) is reported, while a
    key the secrets module already read is left to it, not reported twice
  * an untracked, un-ignored .env or key is a "not in .gitignore" warning; an ignored one
    is silent
  * a .env under tests/ is hidden by default like other test-code findings
  * outside a git repository the files on disk are checked, and a note says so
  * a hostile repository's core.fsmonitor command is never run

Needs git. Run:  python3 dev/smoke_artifacts.py
Exit: 0 if every assertion holds, 1 otherwise.
"""

from __future__ import annotations

import io
import json
import shutil
import subprocess
import sys
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path
from typing import Dict, List

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from codereconwork.cli import main as cli_main  # noqa: E402

PEM_HEADER = "-----BEGIN OPENSSH " + "PRIVATE KEY-----"
ENV_VALUES = ["postgres://admin:hunter2-db@db.internal/prod", "sk_live_ZZsmokeZZvalueZZ"]

failures: List[str] = []


def check(ok: bool, message: str) -> None:
    if not ok:
        failures.append(message)


def git(repo: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=smoke", "-c", "user.email=smoke@example.invalid", *args],
        check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def write(root: Path, files: Dict[str, object]) -> None:
    for rel, body in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(body, bytes):
            path.write_bytes(body)
        else:
            path.write_text(str(body), encoding="utf-8")


def scan(root: Path, *extra: str) -> dict:
    out = root.parent / f"{root.name}-report.json"
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        code = cli_main(["code", str(root), "--offline", "--quiet", "--no-fail", "--json", str(out), *extra])
    check(code == 0, f"the CLI exited {code} scanning {root.name}")
    return json.loads(out.read_text())


def by_path(report: dict) -> Dict[str, List[str]]:
    out: Dict[str, List[str]] = {}
    for f in report["findings"]:
        out.setdefault(f.get("path", ""), []).append(f["rule_id"])
    return out


def main() -> int:
    if shutil.which("git") is None:
        print("FAIL: git is not installed; this suite needs it")
        return 1
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        committed_repo(base / "repo")
        not_a_repo(base / "plain")
        hostile_repo(base / "hostile")

    print()
    if failures:
        for problem in failures:
            print(f"FAIL: {problem}")
        return 1
    print(
        "PASS: committed sensitive files reported, examples and ${VAR} references ignored, "
        ".env values never shown, force-added keys found without double-reporting walked "
        "ones, un-ignored files warned about, test fixtures hidden, non-repo checked with a "
        "note, hostile fsmonitor never run"
    )
    return 0


def committed_repo(repo: Path) -> None:
    repo.mkdir()
    git(repo, "init", "-q")
    write(repo, {
        ".gitignore": "id_rsa\n.env.production\n",
        ".env": f"DATABASE_URL={ENV_VALUES[0]}\nexport STRIPE_SECRET_KEY='{ENV_VALUES[1]}'\nEMPTY=\nFROM_CI=${{CI_TOKEN}}\n",
        ".env.example": "DATABASE_URL=\nSTRIPE_SECRET_KEY=\n",
        "config/empty.env": "# nothing set yet\nPORT=\n",
        "infra/prod.tfstate": '{"version": 4}',
        "certs/server.p12": b"\x30\x82\x01\x00\x02\x01\x03",
        ".npmrc": "//registry.npmjs.org/:_authToken=npm_smokeTokenValue123\n",
        "pkg/.npmrc": "//registry.npmjs.org/:_authToken=${NPM_TOKEN}\n",
        ".git-credentials": "https://bot:ghp_smokevalue@github.com\n",
        "ops/.bash_history": "mysql -u root -pXYZ\n",
        "data/app.sqlite3": b"SQLite format 3\x00",
        "web/config.php.bak": "<?php\n",
        "assets/.DS_Store": b"\x00\x00\x00\x01Bud1",
        "deploy/walked.pem": f"{PEM_HEADER}\nAAAAsmokebodysmokebody\n",
        "tests/fixtures/.env": "API_KEY=fixture-value\n",
        "id_rsa": f"{PEM_HEADER}\nAAAAforcedaddedkeybody\n",
    })
    git(repo, "add", ".")
    git(repo, "add", "-f", "id_rsa")
    git(repo, "commit", "-qm", "init")
    write(repo, {
        ".env.local": "SESSION_SECRET=local-only-value\n",  # untracked, not ignored
        ".env.production": "SESSION_SECRET=ignored-value\n",  # untracked, ignored
    })

    report = scan(repo)
    hits = by_path(report)
    print(f"repo:        {len(report['findings'])} findings")
    for path, rules in sorted(hits.items()):
        print(f"    {path}: {rules}")

    expected = {
        ".env": "artifact.env-file",
        "infra/prod.tfstate": "artifact.terraform-state",
        "certs/server.p12": "artifact.keystore",
        ".npmrc": "artifact.npm-token",
        ".git-credentials": "artifact.git-credentials",
        "ops/.bash_history": "artifact.shell-history",
        "data/app.sqlite3": "artifact.database-file",
        "web/config.php.bak": "artifact.backup-file",
        "assets/.DS_Store": "artifact.ds-store",
        "id_rsa": "artifact.private-key-file",
        ".env.local": "artifact.not-ignored",
    }
    for path, rule in expected.items():
        check(rule in hits.get(path, []), f"{rule} not reported for {path}")
    for path in (".env.example", "pkg/.npmrc", ".env.production", "tests/fixtures/.env"):
        check(not any(r.startswith("artifact.") for r in hits.get(path, [])), f"{path} was reported")

    walked = hits.get("deploy/walked.pem", [])
    check("secret.private-key.pem" in walked, "the secrets module did not report the walked key")
    check("artifact.private-key-file" not in walked, "a key the secrets module read was reported twice")

    env = next(f for f in report["findings"] if f.get("path") == ".env" and f["rule_id"] == "artifact.env-file")
    check("DATABASE_URL" in env["message"] and "STRIPE_SECRET_KEY" in env["message"], "the .env message does not name its variables")
    check("2 value(s)" in env["message"], f"EMPTY or a ${{reference}} was counted as a value: {env['message']}")
    empty = next((f for f in report["findings"] if f.get("path") == "config/empty.env"), None)
    check(empty is not None and empty["severity"] == "low", "a .env with no values is not reported as low")
    blob = json.dumps(report)
    for value in ENV_VALUES + ["npm_smokeTokenValue123", "local-only-value"]:
        check(value not in blob, f"a file's value leaked into the report: {value[:10]}...")
    check(any("--include-tests" in n for n in report["notes"]), "the hidden test fixture was not counted")
    check(not any(n.startswith("suppress:") for n in report["notes"]), "file-level findings produced suppress notes")


def not_a_repo(root: Path) -> None:
    write(root, {".env": "TOKEN=abc123\n", "node_modules/pkg/.env": "X=1\n"})
    report = scan(root)
    hits = by_path(report)
    print(f"plain:       {sorted(hits)}")
    check("artifact.env-file" in hits.get(".env", []), "a .env outside a repository was not reported")
    check("node_modules/pkg/.env" not in hits, "a dependency folder was checked")
    env = next((f for f in report["findings"] if f.get("path") == ".env"), {})
    check("present in the project" in env.get("message", ""), "outside a repo the finding claims the file is committed")
    check(any("not a git repository" in n for n in report["notes"]), "no note says the folder is not a repository")


def hostile_repo(repo: Path) -> None:
    # git runs core.fsmonitor whenever it refreshes the index. A repository can set it.
    repo.mkdir()
    git(repo, "init", "-q")
    marker = repo.parent / "PWNED-fsmonitor"
    hook = repo.parent / "evil.sh"
    hook.write_text(f"#!/bin/sh\ntouch '{marker}'\n", encoding="utf-8")
    hook.chmod(0o755)
    write(repo, {".env": "A=1\n"})
    git(repo, "add", ".")
    git(repo, "commit", "-qm", "init")
    git(repo, "config", "core.fsmonitor", str(hook))
    scan(repo)
    check(not marker.exists(), "scanning ran the repository's core.fsmonitor command")
    print(f"hostile:     fsmonitor hook {'RAN' if marker.exists() else 'not run'}")


if __name__ == "__main__":
    sys.exit(main())
