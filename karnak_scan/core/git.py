"""Running git against a repository the user does not necessarily trust.

A pentester points this tool at a client's code drop; a founder points it at a template
they downloaded. Either way the repository's own `.git/config` is attacker-controlled,
and git will run commands from it during ordinary read operations:

* `diff.<driver>.textconv` and `diff.external` run during `git log -p` / `git diff`
* `core.fsmonitor` runs whenever the index is refreshed (`status`, `ls-files -m`, ...)
* `core.pager`, `core.sshCommand`, credential helpers, `core.hooksPath` and friends

So every invocation goes through `run_git`, which neutralises the ones a read can reach:
`--no-ext-diff` / `--no-textconv` on diff-producing commands, `core.fsmonitor=false`,
`core.hooksPath` pointed at nothing, no pager, no prompts, and a scrubbed environment so a
`GIT_DIR` or `GIT_CONFIG_*` in the user's shell cannot redirect it. git's own
`safe.directory` ownership check is deliberately left alone: when it refuses a repository
owned by someone else, that refusal is surfaced as a skip reason, not bypassed.
"""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path
from typing import Iterator, List, Optional, Sequence

# Applied with -c on every call. Later -c wins over the repository's config.
_SAFE_CONFIG = (
    "core.fsmonitor=false",
    "core.hooksPath=" + os.devnull,
    "core.pager=cat",
    "core.quotePath=false",
    "credential.helper=",
    "protocol.allow=never",
)

# Commands that render diffs, where external diff drivers and textconv filters run.
_DIFF_COMMANDS = frozenset({"log", "show", "diff"})


class GitError(Exception):
    """git is missing, the path is not a repository, or a command failed."""


def git_available() -> bool:
    return shutil.which("git") is not None


def _env() -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(
        GIT_TERMINAL_PROMPT="0",
        GIT_PAGER="cat",
        GIT_CONFIG_NOSYSTEM="1",
        GIT_OPTIONAL_LOCKS="0",
        LC_ALL="C",
    )
    return env


def _argv(root: Path, args: Sequence[str]) -> List[str]:
    argv = ["git", "-C", str(root)]
    for item in _SAFE_CONFIG:
        argv += ["-c", item]
    if not args:
        return argv
    argv.append(args[0])
    if args[0] in _DIFF_COMMANDS:
        argv += ["--no-ext-diff", "--no-textconv"]
    return argv + list(args[1:])


def run_git(root: Path, args: Sequence[str], *, timeout: float = 120.0) -> bytes:
    """Run one git command and return stdout. Raises GitError with git's own message."""
    if not git_available():
        raise GitError("git is not installed")
    try:
        proc = subprocess.run(
            _argv(root, args),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_env(),
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise GitError(f"git {args[0]} timed out after {timeout:.0f}s") from exc
    if proc.returncode != 0:
        message = proc.stderr.decode("utf-8", "replace").strip().splitlines()
        raise GitError(message[-1] if message else f"git {args[0]} exited {proc.returncode}")
    return proc.stdout


def stream_git(root: Path, args: Sequence[str]) -> Iterator[bytes]:
    """Yield stdout lines of a long-running git command without holding it all in memory."""
    if not git_available():
        raise GitError("git is not installed")
    proc = subprocess.Popen(
        _argv(root, args),
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=_env(),
    )
    assert proc.stdout is not None
    try:
        for line in proc.stdout:
            yield line
    finally:
        proc.stdout.close()
        stderr = proc.stderr.read() if proc.stderr else b""
        if proc.stderr:
            proc.stderr.close()
        code = proc.wait()
    if code not in (0, -13):  # -13: we stopped reading early (SIGPIPE)
        message = stderr.decode("utf-8", "replace").strip().splitlines()
        raise GitError(message[-1] if message else f"git {args[0]} exited {code}")


def clone_https(url: str, dest: Path, *, depth: int, timeout: float) -> None:
    """Shallow-clone a repository over https only, for the hosted scanner.

    Every other transport (file://, ssh, git://, ext::) stays blocked by
    protocol.allow=never, so a URL cannot make the server read its own disk or reach
    an internal host over another protocol. No credential helper and no prompt: a
    private or missing repository fails fast instead of hanging. No tags, one branch,
    no submodules.
    """
    if not git_available():
        raise GitError("git is not installed")
    argv = ["git"]
    for item in _SAFE_CONFIG:
        argv += ["-c", item]
    argv += [
        "-c", "protocol.https.allow=always",
        "clone", "--quiet", "--depth", str(depth), "--no-tags", "--single-branch",
        "--", url, str(dest),
    ]
    try:
        proc = subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=_env(),
            timeout=timeout,
        )
    except subprocess.TimeoutExpired as exc:
        raise GitError(f"cloning took longer than {timeout:.0f}s") from exc
    if proc.returncode != 0:
        message = proc.stderr.decode("utf-8", "replace").strip().splitlines()
        raise GitError(message[-1] if message else f"git clone exited {proc.returncode}")


def repo_toplevel(path: Path) -> Optional[Path]:
    """The work tree root containing `path`, or None if it is not inside a repository."""
    try:
        out = run_git(path, ["rev-parse", "--show-toplevel"], timeout=15)
    except GitError:
        return None
    top = out.decode("utf-8", "replace").strip()
    return Path(top) if top else None


def why_not_a_repo(path: Path) -> str:
    """A human reason for repo_toplevel() being None, for a skip note."""
    if not git_available():
        return "git is not installed"
    try:
        run_git(path, ["rev-parse", "--show-toplevel"], timeout=15)
    except GitError as exc:
        text = str(exc)
        if "dubious ownership" in text or "safe.directory" in text:
            return (
                "git refused the repository because it is owned by another user "
                "(git's safe.directory protection); run as the owner, or add it with "
                "`git config --global --add safe.directory <path>` if you trust it"
            )
        return "not a git repository"
    return "not a git repository"


def ls_files(root: Path, *extra: str) -> List[str]:
    """Paths git lists, relative to `root`, NUL-separated so odd names survive."""
    out = run_git(root, ["ls-files", "-z", *extra])
    return [p for p in out.decode("utf-8", "replace").split("\0") if p]
