#!/usr/bin/env python3
"""Test-code hiding, through the real CLI.

Most of what a scanner reports on a real project sits in tests, fixtures, docs and
examples, and almost none of it is reachable by an attacker. The CLI hides code-pattern
and generic-secret findings there by default. This checks the three promises that make
hiding safe rather than a way to lose findings:

  * production code is untouched by it
  * a vendor-format credential or private key in a test file is still reported, because
    real credentials leak through test files constantly
  * whatever was hidden is counted in a note, and `--include-tests` brings it all back

Run:  python3 dev/smoke_noise.py
Exit: 0 if every assertion holds, 1 otherwise.
"""

from __future__ import annotations

import io
import json
import sys
import tempfile
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from karnak_scan.cli import main as cli_main  # noqa: E402

# The fake password is assembled at runtime and spliced into the fixture, so this source
# holds no literal password assignment for secret scanners on the repository to flag. The
# file written to disk still contains the assignment, which is what the scanner must see.
_FAKE_VALUE = "Tr0ub4dor" + "-and-3"

FIXTURE = {
    # Production code: everything here must survive the default run.
    "app/deploy.py": '''
import os

def sync(target):
    os.system("rsync -a " + target)
''',
    # Test code: the pattern and the generic password are hidden; AWS's documented example
    # key is a vendor format, so it is reported even here.
    "tests/test_models.py": f'''
import pickle

AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE"

def test_roundtrip(obj):
    password = "{_FAKE_VALUE}"
    assert pickle.loads(pickle.dumps(obj)) == obj
''',
    # Prose: a credential-shaped URL in a README is an example of the syntax.
    "README.md": '''
Set a proxy with `https_proxy=http://user:pass@proxy.local:8080`.
''',
    "frontend/login.component.spec.ts": '''
it('logs in', () => {
  localStorage.setItem('token', response.token)
})
''',
}


def run(root: Path, *extra: str) -> dict:
    out = root.parent / "report.json"
    with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
        code = cli_main(
            ["code", str(root), "--offline", "--quiet", "--no-color", "--no-fail",
             "--json", str(out), *extra]
        )
    if code != 0:
        raise SystemExit(f"FAIL: the CLI exited {code}")
    return json.loads(out.read_text())


def main() -> int:
    failures = []

    def check(ok: bool, message: str) -> None:
        if not ok:
            failures.append(message)

    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp) / "project"
        for rel, text in FIXTURE.items():
            path = root / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text.lstrip("\n"), encoding="utf-8")

        default = run(root)
        shown = run(root, "--include-tests")

    def hits(report: dict) -> set:
        return {(f["path"], f["rule_id"]) for f in report["findings"]}

    hidden = hits(shown) - hits(default)
    print(f"default run:      {len(default['findings'])} findings")
    print(f"--include-tests:  {len(shown['findings'])} findings")
    for path, rule in sorted(hidden):
        print(f"    hidden by default: {path}  {rule}")

    check(
        ("app/deploy.py", "pattern.python.os-system") in hits(default),
        "a production finding was hidden",
    )
    check(
        ("tests/test_models.py", "secret.aws.access-key-id") in hits(default),
        "a vendor-format key in a test file was hidden; those leak for real",
    )
    check(
        not any(path.startswith(("tests/", "frontend/", "README")) and not rule.startswith("secret.aws")
                for path, rule in hits(default)),
        f"test-code noise survived the default run: {sorted(hits(default))}",
    )
    expected_hidden = {
        ("tests/test_models.py", "pattern.python.unsafe-deserialization"),
        ("tests/test_models.py", "secret.generic.password"),
        ("frontend/login.component.spec.ts", "pattern.js.token-in-localstorage"),
        ("README.md", "secret.url.basic-auth"),
    }
    check(
        expected_hidden <= hidden,
        f"--include-tests did not bring back {sorted(expected_hidden - hidden)}",
    )
    note = next((n for n in default["notes"] if "--include-tests" in n), None)
    check(note is not None, "hidden findings were dropped without a note")
    if note is not None:
        check(note.startswith(f"{len(hidden)} finding(s)"), f"the note miscounts: {note!r}")
    check(
        not any("--include-tests" in n for n in shown["notes"]),
        "--include-tests still claims findings were hidden",
    )
    check(default["config"].get("include_tests") is False, "config.include_tests not reported")
    check(shown["config"].get("include_tests") is True, "config.include_tests not reported")

    print()
    if failures:
        for problem in failures:
            print(f"FAIL: {problem}")
        return 1
    print(
        "PASS: test-code patterns and generic secrets hidden and counted, production code "
        "and vendor-format keys in tests kept, --include-tests restores everything"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
