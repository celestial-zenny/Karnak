"""Secrets that were deleted from the code but are still in its git history.

These are the most dangerous credentials a scan can find, because they look fixed. Someone
noticed the key, deleted the line, committed, and moved on; the key is still in the object
store of every clone and fork, and nobody rotated it because the code is "clean". The
secrets module cannot see them, because it reads the working tree.

How it works: the lines *added* by each of the last `--history-depth` commits (all
branches) are replayed through the same `SecretScanner` the secrets module uses, so the
same rules, filters and masking apply. Each credential is then checked against the
current file at that path. Still there: the secrets module already reports it, so it is
dropped here. Gone: it is reported once, at the commit that first introduced it.

git runs through `core.git`, so a hostile repository's diff drivers, textconv filters
and fsmonitor never execute. Shallow clones are scanned as far as they go and say so.
"""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath
from typing import Dict, List, Optional, Set, Tuple

from ..core.context import ScanContext
from ..core.engine import ScanModule, register
from ..core.finding import Finding
from ..core.git import GitError, git_available, repo_toplevel, run_git, stream_git, why_not_a_repo
from ..core.walker import language_for
from .secrets import SecretScanner, build_scanner

_HUNK = re.compile(rb"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")
_COMMIT_MARK = b"\x01"
# Lines this long are minified or generated; nothing a human pasted a key into.
_MAX_LINE = 2000
# Bounded per file per commit, so one giant generated diff cannot stall the scan.
_MAX_ADDED_BYTES = 1024 * 1024
_SKIP_NAMES = frozenset({
    "package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "pipfile.lock",
    "cargo.lock", "composer.lock", "gemfile.lock", "go.sum", "npm-shrinkwrap.json",
})


class _Added:
    """Lines one commit added to one file, with their line numbers in that commit."""

    __slots__ = ("lines", "numbers", "size")

    def __init__(self) -> None:
        self.lines: List[str] = []
        self.numbers: List[int] = []
        self.size = 0


@register
class GitHistoryModule(ScanModule):
    name = "githist"
    description = "Secrets deleted from the code that are still in git history"
    phase = "code"
    requires_git = True

    def __init__(self) -> None:
        self._stats: Dict[str, int] = {}

    def stats(self) -> Dict[str, int]:
        return dict(self._stats)

    def unavailable(self, ctx) -> Optional[str]:
        base = super().unavailable(ctx)
        if base:
            return base
        if not git_available():
            return "git is not installed, so history could not be searched"
        if repo_toplevel(ctx.root) is None:
            return f"{why_not_a_repo(ctx.root)}, so there is no history to search"
        return None

    def run(self, ctx: ScanContext) -> List[Finding]:
        root = Path(ctx.root)
        top = repo_toplevel(root)
        assert top is not None  # unavailable() checked
        # Paths in the log are relative to the top level; findings are relative to root.
        try:
            prefix = root.resolve().relative_to(top.resolve()).as_posix()
        except ValueError:
            prefix = ""
        prefix = "" if prefix == "." else prefix
        depth = max(1, int(ctx.config.history_depth))
        self._stats = {"commits": 0, "diffs": 0, "candidates": 0, "still_present": 0}

        try:
            shallow = run_git(top, ["rev-parse", "--is-shallow-repository"], timeout=15).strip() == b"true"
            total = int(run_git(top, ["rev-list", "--all", "--count"], timeout=60).strip() or 0)
        except (GitError, ValueError) as exc:
            raise GitError(f"could not read the repository's history: {exc}") from exc
        if total == 0:
            ctx.note("githist: the repository has no commits yet")
            return []

        scanner = build_scanner(ctx)
        found: Dict[str, Tuple[Finding, str]] = {}  # seed -> (finding, path relative to root)
        self._walk_log(top, prefix, depth, scanner, found, ctx)

        searched = min(depth, total)
        if shallow:
            ctx.note(
                f"githist: this is a shallow clone, so only {searched} commit(s) of history "
                f"were available to search; clone with full history for a complete check"
            )
        elif total > depth:
            ctx.note(
                f"githist: searched the newest {depth} of {total} commits; raise "
                f"--history-depth to search further back"
            )

        out: List[Finding] = []
        current: Dict[str, Set[str]] = {}
        anywhere: Optional[Set[str]] = None
        for seed, (finding, rel) in found.items():
            if rel not in current:
                current[rel] = self._seeds_on_disk(root / rel, rel, scanner)
            if seed not in current[rel]:
                # A file that was moved or renamed still holds the key, at another path.
                # Scanning the whole tree is only paid for when a candidate needs it.
                if anywhere is None:
                    anywhere = set()
                    for sf in ctx.files:
                        anywhere |= self._seeds_on_disk(Path(sf.abspath), sf.relpath, scanner)
                if seed not in anywhere:
                    out.append(finding)
                    continue
            self._stats["still_present"] += 1
        return out

    def _walk_log(
        self,
        top: Path,
        prefix: str,
        depth: int,
        scanner: SecretScanner,
        found: Dict[str, Tuple[Finding, str]],
        ctx: ScanContext,
    ) -> None:
        args = [
            "log", "--all", "-p", "-U0", "--no-color", "--no-renames",
            f"-n{depth}", "--format=%x01%H %aI",
        ]
        if prefix:
            args += ["--", prefix]
        commit, date = "", ""
        path: Optional[str] = None
        added: Optional[_Added] = None
        next_line = 0

        def flush() -> None:
            if added is None or path is None or not added.lines:
                return
            self._stats["diffs"] += 1
            self._scan_added(added, path, commit, date, prefix, scanner, found, ctx)

        for raw in stream_git(top, args):
            if raw.startswith(_COMMIT_MARK):
                flush()
                added, path = None, None
                self._stats["commits"] += 1
                head = raw[1:].decode("utf-8", "replace").strip().split(" ", 1)
                commit, date = head[0], head[1] if len(head) > 1 else ""
            elif raw.startswith(b"diff --git "):
                flush()
                added, path = None, None
            elif raw.startswith(b"+++ "):
                target = raw[4:].rstrip(b"\n").decode("utf-8", "replace")
                if target.startswith("b/") and PurePosixPath(target).name.lower() not in _SKIP_NAMES:
                    path, added = target[2:], _Added()
                else:
                    path, added = None, None
            elif raw.startswith(b"@@"):
                m = _HUNK.match(raw)
                next_line = int(m.group(1)) if m else 0
            elif raw.startswith(b"+") and added is not None:
                line = raw[1:].rstrip(b"\r\n")
                if len(line) <= _MAX_LINE and added.size < _MAX_ADDED_BYTES:
                    added.lines.append(line.decode("utf-8", "replace"))
                    added.numbers.append(next_line)
                    added.size += len(line)
                next_line += 1
        flush()

    def _scan_added(
        self,
        added: _Added,
        path: str,
        commit: str,
        date: str,
        prefix: str,
        scanner: SecretScanner,
        found: Dict[str, Tuple[Finding, str]],
        ctx: ScanContext,
    ) -> None:
        rel = path[len(prefix) + 1 :] if prefix and path.startswith(prefix + "/") else path
        hits = scanner.scan(
            "\n".join(added.lines),
            rel,
            language=language_for(PurePosixPath(rel).name),
            module=self.name,
            max_per_rule=ctx.config.max_findings_per_rule_per_file,
        )
        for hit in hits:
            self._stats["candidates"] += 1
            seed = hit.fingerprint_seed or hit.fingerprint
            index = (hit.line or 1) - 1
            line_no = added.numbers[index] if 0 <= index < len(added.numbers) else None
            short = commit[:10]
            day = date[:10]
            # The log runs newest first, so a later sighting is an older commit: keep
            # overwriting, and the survivor is the commit that introduced the secret.
            found[seed] = (self._history_finding(hit, rel, line_no, short, day), rel)

    def _history_finding(
        self, hit: Finding, rel: str, line_no: Optional[int], commit: str, day: str
    ) -> Finding:
        masked = hit.extra.get("masked", "the value")
        base = hit.rule_id[len("secret."):] if hit.rule_id.startswith("secret.") else hit.rule_id
        extra = {k: v for k, v in hit.extra.items() if k in ("masked", "jwt", "occurrences")}
        extra.update(detection="git-history", commit=commit, commit_date=day)
        return Finding(
            rule_id=f"history.{base}",
            title=f"{hit.title} in git history",
            severity=hit.severity,
            confidence=hit.confidence,
            message=(
                f"{masked} was added to {rel} in commit {commit} ({day}) and later removed "
                f"from the code, but it is still in the repository's history: anyone with a "
                f"clone or fork can recover it."
            ),
            path=rel,
            line=line_no,
            snippet=hit.snippet,
            module=self.name,
            remediation=(
                "Deleting a secret from the code does not revoke it. Rotate or revoke it now. "
                "Purging it from history (git filter-repo, then a force-push and fresh clones "
                "everywhere) only helps after it has been rotated, because copies already exist."
            ),
            references=["https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/removing-sensitive-data-from-a-repository"],
            tags=sorted(set(hit.tags) | {"git-history"}),
            cwe=hit.cwe,
            fingerprint_seed=hit.fingerprint_seed,
            extra=extra,
        )

    @staticmethod
    def _seeds_on_disk(path: Path, rel: str, scanner: SecretScanner) -> Set[str]:
        """Credential identities in the current version of a file; empty if it is gone."""
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return set()
        hits = scanner.scan(text, rel, language=language_for(path.name), max_per_rule=10_000)
        return {h.fingerprint_seed or h.fingerprint for h in hits}
