#!/usr/bin/env python3
"""Noise and recall benchmark: scan pinned public repositories and diff per-rule counts.

The smoke suites prove the pipeline works on fixtures written to be caught. They cannot
say how loud the scanner is on code nobody planted bugs in, and loudness is what gets a
scanner muted. This script answers that question with numbers, so a heuristic change is
judged by what it does to real code rather than by how reasonable it sounds.

Repositories and their pinned commits live in `dev/corpus.json`. Each is fetched once at
exactly that commit into a cache directory and scanned with `--offline`, so two runs on
the same tree give the same counts. Results are compared with `dev/corpus_baseline.json`:

  * a count that RISES on a 'real' project is a regression: new noise.
  * a count that FALLS on a 'vulnerable' project needs explaining: lost recall, or
    noise that happened to live in a training app.

Both are printed. Rises on 'real' projects exit 1; falls on 'vulnerable' projects are
reported but do not fail, because removing a false positive from a training app is a
legitimate change. Accept the new counts with `--update` once they are explained.

Needs git and network access on first run; scans are offline after that.

Run:  python3 dev/corpus.py                  # scan everything, diff against the baseline
      python3 dev/corpus.py --only django    # one repository (repeatable)
      python3 dev/corpus.py --update         # rewrite the baseline with these counts
      python3 dev/corpus.py --rule debug     # per-file hits for rules matching 'debug'
Exit: 0 no regression, 1 noise rose on a real project, 2 a fetch or scan failed.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "dev" / "corpus.json"
BASELINE = ROOT / "dev" / "corpus_baseline.json"
DEFAULT_CACHE = Path(os.environ.get("XDG_CACHE_HOME", Path.home() / ".cache")) / "codereconwork" / "corpus"


def fetch(repo: dict, cache: Path) -> Path:
    """Check out `repo` at its pinned commit, fetching only that commit."""
    dest = cache / repo["name"]
    if (dest / ".git").is_dir():
        head = subprocess.run(
            ["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, text=True
        ).stdout.strip()
        if head == repo["commit"]:
            return dest
    else:
        dest.mkdir(parents=True, exist_ok=True)
        subprocess.run(["git", "init", "-q", str(dest)], check=True)
        subprocess.run(
            ["git", "-C", str(dest), "remote", "add", "origin", repo["url"]], check=True
        )
    subprocess.run(
        ["git", "-C", str(dest), "fetch", "-q", "--depth", "1", "origin", repo["commit"]],
        check=True,
    )
    subprocess.run(["git", "-C", str(dest), "checkout", "-q", "FETCH_HEAD"], check=True)
    return dest


def scan(path: Path) -> List[dict]:
    """Run the real CLI over `path` and return its findings."""
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "report.json"
        proc = subprocess.run(
            [
                sys.executable, "-m", "codereconwork.cli", "code", str(path),
                "--offline", "--quiet", "--no-color", "--no-fail", "--json", str(out),
            ],
            cwd=ROOT,
            capture_output=True,
            text=True,
        )
        if proc.returncode != 0 or not out.exists():
            raise RuntimeError(f"scan exited {proc.returncode}: {proc.stderr.strip()[-500:]}")
        return json.loads(out.read_text())["findings"]


def diff(name: str, kind: str, now: Dict[str, int], before: Optional[Dict[str, int]]) -> int:
    """Print one repository's line and its per-rule changes; return the total change."""
    total_now = sum(now.values())
    if before is None:
        print(f"  {name:<22} {kind:<10} {total_now:>5}  (not in baseline)")
        return 0
    total_before = sum(before.values())
    delta = total_now - total_before
    sign = f"{delta:+d}" if delta else "="
    print(f"  {name:<22} {kind:<10} {total_now:>5}  {sign}")
    for rule in sorted(set(now) | set(before)):
        change = now.get(rule, 0) - before.get(rule, 0)
        if change:
            print(f"      {change:+5d}  {rule}")
    return delta


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n", 1)[0])
    parser.add_argument("--cache", type=Path, default=DEFAULT_CACHE)
    parser.add_argument("--only", action="append", default=[], metavar="NAME")
    parser.add_argument("--update", action="store_true", help="rewrite the baseline")
    parser.add_argument("--rule", metavar="TEXT", help="list hits for rule ids containing TEXT")
    parser.add_argument("--top", type=int, default=0, metavar="N", help="show N noisiest rules")
    args = parser.parse_args()

    repos = json.loads(MANIFEST.read_text())["repos"]
    if args.only:
        repos = [r for r in repos if r["name"] in args.only]
        if not repos:
            print(f"no repository named {args.only} in {MANIFEST.name}")
            return 2
    baseline = json.loads(BASELINE.read_text()) if BASELINE.exists() else {}
    results: Dict[str, Dict[str, int]] = {}
    noisiest: Counter = Counter()
    failed = False

    print(f"cache: {args.cache}\n")
    for repo in repos:
        try:
            findings = scan(fetch(repo, args.cache))
        except (subprocess.CalledProcessError, RuntimeError) as exc:
            print(f"  {repo['name']:<22} FAILED: {exc}")
            failed = True
            continue
        counts = Counter(f["rule_id"] for f in findings)
        results[repo["name"]] = dict(sorted(counts.items()))
        if repo["kind"] == "real":
            noisiest.update(counts)
        if args.rule:
            for f in findings:
                if args.rule in f["rule_id"]:
                    print(
                        f"    {repo['name']}/{f.get('path')}:{f.get('line')}  {f['rule_id']}"
                        f"  [{f['confidence']}]  {(f.get('snippet') or '').strip()[:100]}"
                    )

    print("\nrepository             kind       total  change")
    rises: List[str] = []
    for repo in repos:
        name = repo["name"]
        if name not in results:
            continue
        delta = diff(name, repo["kind"], results[name], baseline.get(name))
        if delta > 0 and repo["kind"] == "real":
            rises.append(name)
        if delta < 0 and repo["kind"] == "vulnerable":
            print(f"      ^ fewer findings on a vulnerable app: lost recall, or removed noise?")

    for kind in ("real", "vulnerable"):
        names = [r["name"] for r in repos if r["kind"] == kind and r["name"] in results]
        print(f"\n{kind}: {sum(sum(results[n].values()) for n in names)} findings across {len(names)} repositories")
    if args.top:
        print(f"\nnoisiest rules on real projects:")
        for rule, count in noisiest.most_common(args.top):
            print(f"  {count:>5}  {rule}")

    if args.update:
        if failed or args.only:
            # A partial run must not erase the counts of repositories it never scanned.
            merged = {**baseline, **results}
        else:
            merged = results
        BASELINE.write_text(json.dumps(merged, indent=1, sort_keys=True) + "\n")
        print(f"\nbaseline written: {BASELINE.relative_to(ROOT)}")
        return 2 if failed else 0
    if failed:
        return 2
    if rises:
        print(f"\nREGRESSION: more findings on real projects: {', '.join(rises)}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
