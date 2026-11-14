"""Secret masking.

Rule for the whole codebase: a credential that Code Recon found must never appear in
full in terminal output, a JSON report, a SARIF file, or a log. Reports get shared in
Slack and attached to tickets; a scanner that echoes the key it found has just widened
the exposure it was hired to detect.

Producers are responsible for calling `redact_in_line` before putting a snippet on a
Finding. `Finding.snippet` is documented as already-redacted.
"""

from __future__ import annotations

import hashlib
from typing import Iterable, Optional

# Show at most this many leading characters, so a human can still recognise *which*
# key it is (matching against a secrets manager) without the value being usable.
_KEEP_HEAD = 4
_KEEP_TAIL = 2
# Below this length, keeping head+tail would reveal most of the value.
_MIN_FOR_PARTIAL = 12
MAX_SNIPPET = 240


def mask(secret: str) -> str:
    """`AKIAIOSFODNN7EXAMPLE` -> `AKIA...LE (20 chars)`."""
    secret = secret.strip()
    if not secret:
        return "<empty>"
    n = len(secret)
    if n < _MIN_FOR_PARTIAL:
        return f"{'*' * n} ({n} chars)"
    return f"{secret[:_KEEP_HEAD]}...{secret[-_KEEP_TAIL:]} ({n} chars)"


def url_without_password(url: str) -> str:
    """`http://user:pw@proxy:8080` -> `http://user:***@proxy:8080`, for notes and reports."""
    scheme, sep, rest = url.partition("://")
    userinfo, at, host = rest.rpartition("@")
    if not sep or not at or ":" not in userinfo:
        return url
    return f"{scheme}://{userinfo.split(':', 1)[0]}:***@{host}"


def fingerprint_secret(secret: str) -> str:
    """Stable identity for a credential without retaining it.

    Used as `Finding.fingerprint_seed` so rotating a key produces a genuinely new
    finding, while reformatting the line around it does not.
    """
    return hashlib.sha256(secret.strip().encode("utf-8", "replace")).hexdigest()[:16]


KEY_MATERIAL_REDACTED = "<key material redacted>"


def snippet_through_marker(line: str, marker: str) -> str:
    """The line up to and including a masked `marker`, with everything after it dropped.

    For private keys the rules match the `-----BEGIN ... PRIVATE KEY-----` header, but
    the credential is what follows it. When a key is stored on one line (a JSON, HCL or
    JS string with `\\n` escapes) masking only the header would print the key body, so
    the rest of the line is never shown.
    """
    first = line.splitlines()[0] if line else ""
    cut = first.find(marker)
    if cut < 0:
        return KEY_MATERIAL_REDACTED
    out = (first[:cut] + mask(marker)).strip()
    if len(out) > MAX_SNIPPET:
        out = out[:MAX_SNIPPET] + "…"
    return f"{out} {KEY_MATERIAL_REDACTED}"


def redact_in_line(line: str, secrets: Iterable[str]) -> str:
    """Replace each secret inside `line` with its masked form, and clamp the length."""
    out = line.rstrip("\n\r")
    for secret in secrets:
        secret = secret.strip()
        if len(secret) >= 6 and secret in out:
            out = out.replace(secret, mask(secret))
    out = out.strip()
    if len(out) > MAX_SNIPPET:
        out = out[:MAX_SNIPPET] + "…"
    return out


def safe_snippet(line: str, secret: Optional[str] = None) -> str:
    """Trim a source line for display, redacting `secret` if given.

    Multi-line matches (PEM blocks) collapse to their first line — the rest is the key
    material itself and has no diagnostic value.
    """
    first = line.splitlines()[0] if line else ""
    return redact_in_line(first, [secret] if secret else [])
