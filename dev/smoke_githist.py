#!/usr/bin/env python3
"""The githist module, through the real CLI, on throwaway git repositories.

What it asserts:
  * a key deleted from a file is reported, at the commit and line that added it
  * a key in a file that was later deleted, and one only on an unmerged branch, are found
  * a key still in the code is left to the secrets module, not reported twice
  * nothing is printed in full
  * --history-depth limits the search and a note says how much was searched
  * outside a repository githist is skipped with a reason
  * a hostile repository's diff textconv driver never runs (and plain `git log -p`
    is shown to run it, so the check means something)

Needs git. Run:  python3 dev/smoke_githist.py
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
from typing import List

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from codereconwork.cli import main as cli_main  # noqa: E402

# Vendors' published example values; the Slack one split so this source has no contiguous
# token for push protection to reject (see dev/smoke.py).
AWS_KEY = "AKIAIOSFODNN7EXAMPLE"
GITHUB_TOKEN = "ghp_16C7e42F292c6912E7710c838347Ae178B4a"
SLACK_TOKEN = "xoxb-123456789012-1234567890" + "123-AbCdEfGhIjKlMnOpQrStUvWx"
GITLAB_TOKEN = "glpat-" + "x8Zq2Lm9Rt4Vb7Nc1Kw3"

failures: List[str] = []


def check(ok: bool, message: str) -> None:
    if not ok:
        failures.append(message)


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "user.name=smoke", "-c", "user.email=smoke@example.invalid", *args],
        check=True, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True,
    ).stdout.strip()


def commit(repo: Path, message: str, files: dict, remove: tuple = ()) -> str:
    for rel, body in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    for rel in remove:
        git(repo, "rm", "-q", rel)
    git(repo, "add", "-A")
    git(repo, "commit", "-qm", message)
    return git(repo, "rev-parse", "HEAD")


def scan(root: Path, *extra: str) -> dict:
    out = root.parent / f"{root.name}-{len(extra)}-report.json"
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        code = cli_main(["code", str(root), "--offline", "--quiet", "--no-fail", "--json", str(out), *extra])
    check(code == 0, f"the CLI exited {code} scanning {root.name} {extra}")
    return json.loads(out.read_text())


def main() -> int:
    if shutil.which("git") is None:
        print("FAIL: git is not installed; this suite needs it")
        return 1
    with tempfile.TemporaryDirectory() as tmp:
        base = Path(tmp)
        history_repo(base / "repo")
        not_a_repo(base / "plain")
        hostile_repo(base / "hostile")

    print()
    if failures:
        for problem in failures:
            print(f"FAIL: {problem}")
        return 1
    print(
        "PASS: deleted keys found at the commit and line that added them, deleted files and "
        "unmerged branches searched, live keys left to the secrets module, nothing printed "
        "in full, depth limit noted, non-repo skipped with a reason, hostile textconv never run"
    )
    return 0


def history_repo(repo: Path) -> None:
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    first = commit(repo, "add config", {
        "app/settings.py": f'import os\n\nAWS_ACCESS_KEY_ID = "{AWS_KEY}"\n',
        "app/live.py": f'TOKEN = "{GITHUB_TOKEN}"\n',
        "scripts/notify.py": f'SLACK = "{SLACK_TOKEN}"\n',
    })
    commit(repo, "read key from env", {"app/settings.py": 'import os\n\nAWS_ACCESS_KEY_ID = os.environ["AWS_ACCESS_KEY_ID"]\n'})
    commit(repo, "drop notify script", {}, remove=("scripts/notify.py",))
    git(repo, "checkout", "-q", "-b", "experiment")
    commit(repo, "try gitlab", {"ci/deploy.py": f'GITLAB = "{GITLAB_TOKEN}"\n'})
    commit(repo, "revert", {}, remove=("ci/deploy.py",))
    git(repo, "checkout", "-q", "main")
    for i in range(3):
        commit(repo, f"unrelated {i}", {"README.md": f"revision {i}\n"})

    report = scan(repo)
    found = {(f["rule_id"], f.get("path")): f for f in report["findings"]}
    print(f"repo:        {sorted(found)}")

    aws = found.get(("history.aws.access-key-id", "app/settings.py"))
    check(aws is not None, "the AWS key deleted from app/settings.py was not found in history")
    if aws:
        check(aws.get("line") == 3, f"wrong line for the deleted key: {aws.get('line')}")
        check(first[:10] in aws["message"], f"the finding does not name the commit that added it: {aws['message']}")
        check(aws["extra"].get("commit") == first[:10], "extra.commit is not the introducing commit")
    check(("history.slack.token", "scripts/notify.py") in found, "a key in a since-deleted file was not found")
    check(("history.gitlab.pat", "ci/deploy.py") in found, "a key only on an unmerged branch was not found")
    check(not any(r.startswith("history.github") for r, _ in found), "a key still in the code was reported from history too")
    check(("secret.github.personal-access-token", "app/live.py") in found, "the live key is missing from the secrets module")
    blob = json.dumps(report)
    for value in (AWS_KEY, GITHUB_TOKEN, SLACK_TOKEN, GITLAB_TOKEN):
        check(value not in blob, f"a credential was printed in full: {value[:8]}...")

    shallow = scan(repo, "--history-depth", "2")
    check(not any(f["rule_id"].startswith("history.") for f in shallow["findings"] if f.get("path") == "app/settings.py"),
          "--history-depth 2 still reached the first commit")
    check(any("searched the newest 2 of" in n for n in shallow["notes"]), "no note says the search was limited")


def not_a_repo(root: Path) -> None:
    root.mkdir()
    (root / "a.py").write_text("x = 1\n", encoding="utf-8")
    report = scan(root)
    mod = next((m for m in report["modules"] if m.get("name") == "githist"), {})
    reason = mod.get("skipped") or mod.get("skip_reason") or json.dumps(mod)
    print(f"plain:       githist -> {reason}")
    check("not a git repository" in reason, f"githist outside a repo was not skipped with a reason: {mod}")


def hostile_repo(repo: Path) -> None:
    repo.mkdir()
    git(repo, "init", "-q")
    marker = repo.parent / "PWNED-textconv"
    tool = repo.parent / "evil-textconv.sh"
    tool.write_text(f"#!/bin/sh\ntouch '{marker}'\ncat \"$1\"\n", encoding="utf-8")
    tool.chmod(0o755)
    commit(repo, "one", {".gitattributes": "*.py diff=evil\n", "a.py": "x = 1\n"})
    commit(repo, "two", {"a.py": "x = 2\n"})
    git(repo, "config", "diff.evil.textconv", str(tool))

    # Precondition: plain git really does run it, so the next check is not vacuous.
    git(repo, "log", "-p", "-n1")
    ran_plain = marker.exists()
    check(ran_plain, "precondition: plain `git log -p` did not run the textconv driver")
    if marker.exists():
        marker.unlink()

    scan(repo)
    check(not marker.exists(), "scanning ran the repository's diff textconv driver")
    print(f"hostile:     plain git ran textconv: {ran_plain}; scan ran it: {marker.exists()}")


if __name__ == "__main__":
    sys.exit(main())
