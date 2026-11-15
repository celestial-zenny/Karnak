"""Files that should never be in a repository: `.env`, key stores, Terraform state, ...

The secrets module reads file *contents* and finds credentials in them. This module asks
a different question, about file *presence*: is something committed whose mere existence
in the repository is the problem? A committed `.env` is a leak even when every value in
it happens to evade a regex; a `.p12` keystore is binary, so no content rule can read it;
Terraform state holds every secret the infrastructure uses, in plain text.

In a git repository the file list comes from `git ls-files`, which is exactly "what is
committed", and includes files force-added past `.gitignore` that the walker skips.
Outside one, files on disk are checked and the report says it could not tell committed
from local. Either way, findings name the file and never print its contents: for a
`.env`, only the variable names that have values.

A second pass lists untracked files git is *not* ignoring. A key or `.env` there is not
leaked yet, but is one `git add .` away from it, which is worth a lower-severity warning.
"""

from __future__ import annotations

import fnmatch
import os
import re
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Dict, List, Optional, Sequence, Set, Tuple

from ..core.context import ScanContext
from ..core.engine import ScanModule, register
from ..core.finding import Confidence, Finding, Severity
from ..core.git import GitError, ls_files, repo_toplevel, why_not_a_repo
from ..core.walker import DEFAULT_EXCLUDE_DIRS

_READ_BYTES = 64 * 1024
_MAX_FILES = 300_000

# A value that is a reference to somewhere else, not a credential: ${NPM_TOKEN}, $(cat x)
_REFERENCE = r"(?!\s*[\"']?\$[{(]?)"


@dataclass(frozen=True)
class ArtifactRule:
    id: str
    title: str
    severity: Severity
    confidence: Confidence
    remediation: str
    cwe: str = "CWE-538"
    names: Tuple[str, ...] = ()  # exact basenames, lowercase
    globs: Tuple[str, ...] = ()  # basename globs, lowercase
    paths: Tuple[str, ...] = ()  # relpath suffixes, lowercase
    exclude: Tuple[str, ...] = ()  # basename globs that never match
    content: Optional["re.Pattern[str]"] = None  # must match the first 64 KiB to fire
    binary_ok: bool = True  # False: a binary file never matches (content rules imply text)
    # Text key files the walker already handed to the secrets module, which reports the
    # key itself; reporting the file again would be the same problem twice.
    leave_to_secrets: bool = False

    def matches_name(self, rel: str) -> bool:
        lower = rel.lower()
        base = PurePosixPath(lower).name
        if any(fnmatch.fnmatch(base, g) for g in self.exclude):
            return False
        return (
            base in self.names
            or any(fnmatch.fnmatch(base, g) for g in self.globs)
            or any(lower == p or lower.endswith("/" + p) for p in self.paths)
        )


_EXAMPLES = ("*.example", "*.sample", "*.template", "*.dist", "*.tmpl", "*.defaults", "*.schema")

RULES: Tuple[ArtifactRule, ...] = (
    ArtifactRule(
        id="artifact.env-file",
        title="Environment file committed",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        names=(".env",),
        globs=(".env.*", "*.env"),
        exclude=_EXAMPLES + (".env.vault",),
        remediation=(
            "Treat every value in it as leaked and rotate it. Then `git rm --cached` the file, "
            "add it to .gitignore, and commit a `.env.example` with the names but no values."
        ),
    ),
    ArtifactRule(
        id="artifact.private-key-file",
        title="Private key file committed",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        names=("id_rsa", "id_dsa", "id_ecdsa", "id_ed25519"),
        globs=("*.pem", "*.key", "*.ppk", "*.p8"),
        exclude=("*.pub",),
        content=re.compile(r"PRIVATE KEY|PuTTY-User-Key-File"),
        binary_ok=False,
        leave_to_secrets=True,
        cwe="CWE-321",
        remediation=(
            "Revoke the key and issue a new one: anyone with a clone has it. Remove it from "
            "the repository and from history (git filter-repo), and keep keys in a secret store."
        ),
    ),
    ArtifactRule(
        id="artifact.keystore",
        title="Keystore or certificate bundle committed",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        globs=("*.p12", "*.pfx", "*.jks", "*.keystore", "*.bks"),
        cwe="CWE-321",
        remediation=(
            "Keystores usually hold private keys, and their passwords are often in the same "
            "repository. Reissue the keys inside, remove the file, and load it at deploy time."
        ),
    ),
    ArtifactRule(
        id="artifact.terraform-state",
        title="Terraform state committed",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        globs=("*.tfstate", "*.tfstate.backup"),
        cwe="CWE-312",
        remediation=(
            "State files contain every resource attribute in plain text, including database "
            "passwords and keys. Rotate those, move state to an encrypted remote backend, and "
            "add `*.tfstate*` to .gitignore."
        ),
    ),
    ArtifactRule(
        id="artifact.npm-token",
        title="npm credentials committed in .npmrc",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        names=(".npmrc",),
        content=re.compile(r"(?m)(?:_authToken|_auth|_password)\s*=" + _REFERENCE + r"\s*\S"),
        remediation=(
            "Revoke the token on npmjs.com. Reference it as `${NPM_TOKEN}` in .npmrc and supply "
            "it from the environment or CI secrets."
        ),
    ),
    ArtifactRule(
        id="artifact.pypi-credentials",
        title="PyPI credentials committed in .pypirc",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        names=(".pypirc",),
        content=re.compile(r"(?mi)^\s*password\s*[=:]" + _REFERENCE + r"\s*\S"),
        remediation="Revoke the token on pypi.org and use trusted publishing or a CI secret.",
    ),
    ArtifactRule(
        id="artifact.netrc",
        title="Login credentials committed in .netrc",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        names=(".netrc", "_netrc"),
        content=re.compile(r"(?i)\bpassword\s+\S"),
        remediation="Change the passwords it lists and remove the file; .netrc belongs in a home directory.",
    ),
    ArtifactRule(
        id="artifact.git-credentials",
        title="Stored git credentials committed",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        names=(".git-credentials",),
        content=re.compile(r"://[^:/\s]+:[^@\s]+@"),
        remediation="Revoke every token or password listed, then remove the file.",
    ),
    ArtifactRule(
        id="artifact.docker-credentials",
        title="Docker registry credentials committed",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        names=(".dockercfg",),
        paths=(".docker/config.json",),
        content=re.compile(r"\"auth\"\s*:\s*\"[^\"]+\""),
        remediation="Revoke the registry token and log in with a credential helper instead.",
    ),
    ArtifactRule(
        id="artifact.aws-credentials",
        title="AWS credentials file committed",
        severity=Severity.CRITICAL,
        confidence=Confidence.HIGH,
        paths=(".aws/credentials",),
        content=re.compile(r"(?i)aws_secret_access_key\s*="),
        remediation="Deactivate the keys in IAM now, then remove the file and use roles or SSO.",
    ),
    ArtifactRule(
        id="artifact.htpasswd",
        title="Password hash file committed",
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        names=(".htpasswd",),
        content=re.compile(r"(?m)^[^:#\s]+:\S+"),
        cwe="CWE-522",
        remediation="Hashes in .htpasswd are often crackable. Change those passwords and keep the file out of the repository.",
    ),
    ArtifactRule(
        id="artifact.password-database",
        title="Password manager database committed",
        severity=Severity.HIGH,
        confidence=Confidence.HIGH,
        globs=("*.kdbx", "*.kdb", "*.1pux", "*.psafe3"),
        remediation="Its security now rests only on the master password. Change it, rotate what it holds, and remove the file.",
    ),
    ArtifactRule(
        id="artifact.database-file",
        title="Database file or dump committed",
        severity=Severity.MEDIUM,
        confidence=Confidence.MEDIUM,
        globs=(
            "*.sqlite", "*.sqlite3", "*.db", "*.mdb", "*.accdb", "*.dump", "*.sql.gz",
            "*.bak.sql", "*dump*.sql", "*backup*.sql",
        ),
        exclude=("thumbs.db",),
        cwe="CWE-359",
        remediation=(
            "Databases and dumps often hold customer data and password hashes. Check what is "
            "in it; if real, remove it from the repository and its history."
        ),
    ),
    ArtifactRule(
        id="artifact.shell-history",
        title="Shell or database client history committed",
        severity=Severity.MEDIUM,
        confidence=Confidence.HIGH,
        names=(
            ".bash_history", ".zsh_history", ".sh_history", ".history", ".mysql_history",
            ".psql_history", ".python_history", ".node_repl_history", ".rediscli_history",
            ".sqlite_history",
        ),
        remediation="Command histories capture passwords typed on command lines. Read it, rotate anything found, and remove it.",
    ),
    ArtifactRule(
        id="artifact.backup-file",
        title="Backup or editor swap file committed",
        severity=Severity.LOW,
        confidence=Confidence.MEDIUM,
        globs=("*.bak", "*.old", "*.orig", "*~", "*.swp", "*.swo", "*.save"),
        cwe="CWE-530",
        remediation=(
            "Old copies keep values that were since removed, and a web server serves `config.php.bak` "
            "as plain text. Delete it and add the pattern to .gitignore."
        ),
    ),
    ArtifactRule(
        id="artifact.ds-store",
        title="macOS .DS_Store committed",
        severity=Severity.INFO,
        confidence=Confidence.HIGH,
        names=(".ds_store",),
        cwe="CWE-548",
        remediation="It lists the folder's file names, which leaks hidden paths when deployed. Delete it and ignore it globally.",
    ),
)

_ENV_LINE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_.]*)\s*=\s*(.*?)\s*$")


def env_assignments(text: str) -> List[str]:
    """Names in a dotenv file that are given a real value (not empty, not a ${reference})."""
    names: List[str] = []
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        m = _ENV_LINE.match(line)
        if not m:
            continue
        value = m.group(2).split(" #", 1)[0].strip().strip("'\"")
        if value and not value.startswith("${") and not value.startswith("$("):
            names.append(m.group(1))
    return names


def _read_head(path: Path) -> Optional[str]:
    """First 64 KiB as text, or None if unreadable or binary."""
    try:
        with open(path, "rb") as fh:
            data = fh.read(_READ_BYTES)
    except OSError:
        return None
    if b"\0" in data:
        return None
    return data.decode("utf-8", "replace")


def _disk_files(root: Path, exclude_dirs: Sequence[str]) -> List[str]:
    skip = set(DEFAULT_EXCLUDE_DIRS) | set(exclude_dirs)
    out: List[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in skip and d != ".git"]
        rel_dir = Path(dirpath).relative_to(root).as_posix()
        for name in filenames:
            out.append(name if rel_dir == "." else f"{rel_dir}/{name}")
            if len(out) >= _MAX_FILES:
                return out
    return out


@register
class ArtifactsModule(ScanModule):
    name = "artifacts"
    description = "Files that should never be committed: .env, keys, keystores, Terraform state, dumps"
    phase = "code"

    def __init__(self) -> None:
        self._stats: Dict[str, int] = {}

    def stats(self) -> Dict[str, int]:
        return dict(self._stats)

    def run(self, ctx: ScanContext) -> List[Finding]:
        root = ctx.root
        self._stats = {"files_checked": 0, "untracked_checked": 0}
        in_repo = repo_toplevel(root) is not None
        untracked: List[str] = []
        if in_repo:
            try:
                files = ls_files(root)
                untracked = ls_files(root, "--others", "--exclude-standard")
            except GitError as exc:
                ctx.note(f"artifacts: git could not list files ({exc}); checked files on disk instead")
                files, in_repo = _disk_files(root, ctx.config.exclude_dirs), False
        else:
            files = _disk_files(root, ctx.config.exclude_dirs)
            ctx.note(
                f"artifacts: {why_not_a_repo(root)}, so files on disk were checked and the "
                f"report cannot tell committed files from local ones"
            )

        walked: Set[str] = {sf.relpath for sf in ctx.files}
        out: List[Finding] = []
        for rel in files:
            self._stats["files_checked"] += 1
            finding = self._check(root, rel, walked, committed=in_repo)
            if finding:
                out.append(finding)
        for rel in untracked:
            self._stats["untracked_checked"] += 1
            finding = self._check(root, rel, walked, committed=False, untracked=True)
            if finding:
                out.append(finding)
        return out

    def _check(
        self, root: Path, rel: str, walked: Set[str], *, committed: bool, untracked: bool = False
    ) -> Optional[Finding]:
        for rule in RULES:
            if not rule.matches_name(rel):
                continue
            if untracked and rule.severity < Severity.HIGH:
                return None  # only warn about the files that would be a real leak
            text: Optional[str] = None
            if rule.content is not None or not rule.binary_ok or rule.id == "artifact.env-file":
                text = _read_head(root / rel)
                if text is None and not rule.binary_ok:
                    return None
            if rule.content is not None and (text is None or not rule.content.search(text)):
                return None
            if rule.leave_to_secrets and rel in walked and not untracked:
                return None
            return self._finding(rule, rel, text, committed=committed, untracked=untracked)
        return None

    def _finding(
        self, rule: ArtifactRule, rel: str, text: Optional[str], *, committed: bool, untracked: bool
    ) -> Finding:
        severity, title = rule.severity, rule.title
        where = "is committed to the repository" if committed else "is present in the project"
        detail = ""
        if rule.id == "artifact.env-file" and text is not None:
            names = env_assignments(text)
            if names:
                shown = ", ".join(names[:6]) + (", …" if len(names) > 6 else "")
                detail = f" It sets {len(names)} value(s): {shown}. Values are not shown."
            else:
                severity = Severity.LOW
                detail = " It sets no values, so nothing in it is leaked today."
        if untracked:
            rule_id = "artifact.not-ignored"
            title = f"Not in .gitignore: {rule.title.replace(' committed', '').lower()}"
            severity = Severity.MEDIUM
            message = (
                f"{rel} is not committed, but git is not ignoring it either: one `git add .` "
                f"would commit it.{detail}"
            )
            remediation = f"Add it to .gitignore now. {rule.remediation}"
        else:
            rule_id = rule.id
            message = f"{rel} {where}.{detail}"
            remediation = rule.remediation
        return Finding(
            rule_id=rule_id,
            title=title,
            severity=severity,
            confidence=rule.confidence,
            message=message,
            path=rel,
            module=self.name,
            remediation=remediation,
            cwe=rule.cwe,
            tags=["artifact", "committed" if committed else "on-disk"],
            fingerprint_seed=rule.id,
            extra={
                "detection": "filename" if rule.content is None else "filename+content",
                "scope": "file",
            },
        )
