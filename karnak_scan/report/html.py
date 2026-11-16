"""Self-contained HTML report, written for the person who has to act on it.

The terminal, JSON and SARIF renderers serve the person running the tool and the
machines downstream of them. This one serves whoever receives the result: a client
reading a pentester's deliverable, or a founder who has never opened a terminal. So it
leads with a plain-English verdict, groups repeated findings into one issue with a list
of places, says how sure each one is in words, and puts the fix next to the problem.

Three properties are load-bearing:

* **Every piece of scanned text is escaped.** A snippet is a line from someone else's
  code, and that code may contain `<script>`. Nothing reaches the page unescaped, and
  the page's Content-Security-Policy forbids scripts outright as a second line.
* **The page makes no network requests.** No web fonts, no CDN, no images by URL. A
  report about a client's code must not tell a third party it was opened, and it must
  render on an air-gapped laptop.
* **It is honest about coverage.** A skipped or failed module is shown above the fold
  as an incomplete scan, and hidden test-code findings are counted, exactly as the other
  renderers do, because every count here comes from the same `ReportPayload`.

Also used as the results view of `karnak ui`, which shows this same page.
"""

from __future__ import annotations

import html
from typing import Dict, Iterable, List, Optional, Tuple

from ..core.finding import Confidence, Finding, Severity
from ..web.brand import logo_svg
from .payload import ReportPayload, detection_of

# What each severity means to someone who is not a security engineer.
SEVERITY_MEANING: Dict[Severity, str] = {
    Severity.CRITICAL: "Fix immediately. An attacker could take over the system or steal data.",
    Severity.HIGH: "Fix soon. A serious weakness an attacker could use.",
    Severity.MEDIUM: "Should be fixed. It weakens security, usually alongside another problem.",
    Severity.LOW: "Minor. Fix when convenient.",
    Severity.INFO: "For information. Not a problem on its own.",
}

CONFIDENCE_MEANING: Dict[Confidence, str] = {
    Confidence.CONFIRMED: "Confirmed",
    Confidence.HIGH: "Very likely real",
    Confidence.MEDIUM: "Likely real, worth checking",
    Confidence.LOW: "Possible, needs checking",
}

DETECTION_MEANING: Dict[str, str] = {
    "ast": "found by analysing the code's structure",
    "regex": "found by pattern matching",
    "osv": "found in the OSV.dev vulnerability database",
    "filename": "found by file name",
    "filename+content": "found by file name and contents",
    "git-history": "found in git history",
    "parsed": "found by reading the file's structure",
}

_SEVERITIES = (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO)

_CSS = """
:root {
  --bg: #f6f7f9; --card: #ffffff; --text: #1b1f24; --muted: #5b6573; --line: #dde1e6;
  --code-bg: #f1f3f5; --accent: #0B6E46; --brand: #0B6E46; --brand-deep: #1E9E68;
  --critical: #b3261e; --critical-bg: #fde8e7;
  --high: #c2410c; --high-bg: #fdeee5;
  --medium: #a16207; --medium-bg: #fdf5dc;
  --low: #2563eb; --low-bg: #e6eefd;
  --info: #4b5563; --info-bg: #eceff2;
  --ok: #15803d; --ok-bg: #e5f5ea; --warn-bg: #fff4d6; --warn: #8a5a00;
}
@media (prefers-color-scheme: dark) {
  :root {
    --bg: #0B0D10; --card: #11151A; --text: #E8EDF2; --muted: #A9B3BF; --line: #29313B;
    --code-bg: #090B0E; --accent: #6FF0B5; --brand: #3DDC97;
    --critical: #ff8a80; --critical-bg: #3a1b1a;
    --high: #ffab70; --high-bg: #3a2416;
    --medium: #f0c95c; --medium-bg: #352c14;
    --low: #8fb4ff; --low-bg: #182540;
    --info: #b8c0ca; --info-bg: #23292f;
    --ok: #6fd391; --ok-bg: #15301f; --warn-bg: #352c14; --warn: #f0c95c;
  }
}
* { box-sizing: border-box; }
:root { --display: "SF Pro Display", "Segoe UI Variable Display", "Segoe UI", Inter, Roboto, "Helvetica Neue", Arial, sans-serif; }
body { margin: 0; background: var(--bg); color: var(--text);
  font: 15px/1.55 -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif; }
main { max-width: 920px; margin: 0 auto; padding: 28px 16px 64px; }
.brandbar { display: flex; align-items: center; gap: 10px; margin-bottom: 22px; padding-bottom: 14px;
  border-bottom: 1px solid var(--line); color: var(--text); }
.brandbar svg { width: 24px; height: 24px; }
.brandbar b { font: 700 13px var(--display); letter-spacing: .32em; }
.brandbar span { margin-left: auto; font-size: 12px; color: var(--muted); }
h1, h2, h3 { font-family: var(--display); letter-spacing: -.01em; }
h1 { font-size: 26px; margin: 0 0 4px; }
h2 { font-size: 19px; margin: 36px 0 12px; }
h3 { font-size: 16px; margin: 0; }
p { margin: 6px 0; }
a { color: var(--accent); }
.muted { color: var(--muted); }
.small { font-size: 13px; }
code, pre { font: 13px/1.5 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
.meta { color: var(--muted); font-size: 14px; }
.verdict { margin: 24px 0 8px; padding: 18px 20px; border-radius: 10px; border: 1px solid var(--line);
  background: var(--card); }
.verdict.bad { border-left: 6px solid var(--critical); }
.verdict.warn { border-left: 6px solid var(--medium); }
.verdict.good { border-left: 6px solid var(--ok); }
.verdict strong { font-size: 18px; display: block; margin-bottom: 4px; }
.notice { margin: 12px 0; padding: 12px 16px; border-radius: 8px; background: var(--warn-bg);
  color: var(--warn); font-size: 14px; }
.tiles { display: grid; grid-template-columns: repeat(5, 1fr); gap: 10px; margin: 16px 0; }
.tile { background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 12px;
  text-align: center; }
.tile b { display: block; font-size: 26px; line-height: 1.2; }
.tile span { font-size: 13px; color: var(--muted); }
.tile.zero b { color: var(--muted); font-weight: 500; }
.sev-critical { color: var(--critical); } .sev-high { color: var(--high); }
.sev-medium { color: var(--medium); } .sev-low { color: var(--low); } .sev-info { color: var(--info); }
.badge { display: inline-block; font-size: 12px; font-weight: 600; padding: 2px 8px; border-radius: 99px;
  text-transform: uppercase; letter-spacing: .03em; white-space: nowrap; }
.badge.critical { background: var(--critical-bg); color: var(--critical); }
.badge.high { background: var(--high-bg); color: var(--high); }
.badge.medium { background: var(--medium-bg); color: var(--medium); }
.badge.low { background: var(--low-bg); color: var(--low); }
.badge.info { background: var(--info-bg); color: var(--info); }
.sevhead { display: flex; align-items: baseline; gap: 10px; margin: 32px 0 4px; }
.sevhead h2 { margin: 0; }
.issue { background: var(--card); border: 1px solid var(--line); border-radius: 10px; padding: 16px 18px;
  margin: 12px 0; break-inside: avoid; }
.issue-top { display: flex; justify-content: space-between; gap: 12px; align-items: flex-start; }
.facts { margin: 6px 0 10px; font-size: 13px; color: var(--muted); }
.facts span + span::before { content: " · "; }
.fix { background: var(--ok-bg); border-radius: 8px; padding: 10px 12px; margin: 10px 0; font-size: 14px; }
.fix b { color: var(--ok); }
.places { list-style: none; margin: 8px 0 0; padding: 0; }
.places li { border-top: 1px solid var(--line); padding: 8px 0; }
.place { font-weight: 600; font-size: 14px; word-break: break-all; }
pre { background: var(--code-bg); border-radius: 6px; padding: 8px 10px; margin: 6px 0 4px;
  white-space: pre-wrap; word-break: break-all; }
.refs a { color: var(--accent); }
table { width: 100%; border-collapse: collapse; background: var(--card); border: 1px solid var(--line);
  border-radius: 10px; overflow: hidden; font-size: 14px; }
th, td { text-align: left; padding: 8px 12px; border-bottom: 1px solid var(--line); vertical-align: top; }
th { color: var(--muted); font-weight: 600; font-size: 13px; }
tr:last-child td { border-bottom: none; }
ul.notes { padding-left: 20px; font-size: 14px; }
footer { margin-top: 48px; font-size: 13px; color: var(--muted); border-top: 1px solid var(--line);
  padding-top: 16px; }
@media (max-width: 640px) {
  .tiles { grid-template-columns: repeat(3, 1fr); }
  .issue-top { flex-direction: column; }
}
@media print {
  body { background: #fff; color: #000; font-size: 12px; }
  main { max-width: none; padding: 0; }
  .issue, .verdict, .tile, table { border-color: #bbb; }
  a { color: inherit; }
}
"""


def _e(value: object) -> str:
    """Escape for both text and attribute context. The only way text reaches the page."""
    return html.escape("" if value is None else str(value), quote=True)


def _plural(count: int, word: str) -> str:
    return f"{count} {word}" if count == 1 else f"{count} {word}s"


def _group(findings: Iterable[Finding]) -> Dict[Severity, List[Tuple[str, List[Finding]]]]:
    """Severity -> [(rule_id, findings)], issues ordered by how many places they hit."""
    by_sev: Dict[Severity, Dict[str, List[Finding]]] = {}
    for f in findings:
        by_sev.setdefault(f.severity, {}).setdefault(f.rule_id, []).append(f)
    out: Dict[Severity, List[Tuple[str, List[Finding]]]] = {}
    for sev, groups in by_sev.items():
        out[sev] = sorted(
            groups.items(),
            key=lambda kv: (-max(int(f.confidence) for f in kv[1]), -len(kv[1]), kv[0]),
        )
    return out


def _verdict(payload: ReportPayload) -> Tuple[str, str, str]:
    """(css class, headline, explanation) for the box at the top."""
    counts = payload.severity_counts()
    urgent = counts.get(Severity.CRITICAL, 0) + counts.get(Severity.HIGH, 0)
    total = payload.total_findings
    if urgent:
        return (
            "bad",
            f"{_plural(urgent, 'serious issue')} to fix",
            f"The scan found {_plural(total, 'issue')} in total. Start with the critical and "
            f"high ones below; each comes with how to fix it.",
        )
    if total:
        return (
            "warn",
            f"No serious issues, {_plural(total, 'smaller issue')} to review",
            "Nothing critical or high was found. The issues below are worth fixing, but are "
            "not urgent on their own.",
        )
    if payload.scan_incomplete:
        return (
            "warn",
            "No issues found, but the scan was incomplete",
            "Part of the scan did not run (see below), so a clean result here is not a "
            "clean bill of health.",
        )
    return (
        "good",
        "No issues found",
        "Nothing was found by the checks that ran. Automated scanning cannot prove code is "
        "secure, but none of the common problems it looks for are present.",
    )


def _issue(rule_id: str, findings: List[Finding]) -> str:
    first = findings[0]
    best_conf = max(f.confidence for f in findings)
    detection = detection_of(first)
    facts = [
        f"<span>{_e(CONFIDENCE_MEANING.get(best_conf, best_conf.label))}</span>",
        f"<span>{_e(_plural(len(findings), 'place'))}</span>",
    ]
    if detection:
        facts.append(f"<span>{_e(DETECTION_MEANING.get(detection, detection))}</span>")
    if first.cwe:
        number = first.cwe.split("-")[-1]
        if number.isdigit():
            facts.append(
                f'<span><a href="https://cwe.mitre.org/data/definitions/{number}.html">'
                f"{_e(first.cwe)}</a></span>"
            )
        else:
            facts.append(f"<span>{_e(first.cwe)}</span>")

    places = []
    for f in sorted(findings, key=lambda x: (x.path or x.target or "", x.line or 0)):
        snippet = f"<pre>{_e(f.snippet)}</pre>" if f.snippet else ""
        conf = (
            f' <span class="muted small">({_e(CONFIDENCE_MEANING.get(f.confidence, ""))})</span>'
            if len(findings) > 1 and f.confidence != best_conf
            else ""
        )
        places.append(
            f'<li><div class="place">{_e(f.location)}{conf}</div>{snippet}'
            f'<p class="muted small">{_e(f.message)}</p></li>'
        )

    fix = f'<div class="fix"><b>How to fix:</b> {_e(first.remediation)}</div>' if first.remediation else ""
    refs = [r for r in first.references if r.startswith(("https://", "http://"))]
    refs_html = (
        '<p class="refs small">Further reading: '
        + ", ".join(f'<a href="{_e(r)}">{_e(r)}</a>' for r in refs)
        + "</p>"
        if refs
        else ""
    )
    return (
        f'<article class="issue" id="{_e(rule_id)}">'
        f'<div class="issue-top"><h3>{_e(first.title)}</h3>'
        f'<span class="badge {_e(first.severity.label)}">{_e(first.severity.label)}</span></div>'
        f'<div class="facts">{"".join(facts)}</div>'
        f"{fix}"
        f'<ul class="places">{"".join(places)}</ul>'
        f"{refs_html}"
        f'<p class="muted small">Rule: <code>{_e(rule_id)}</code></p>'
        f"</article>"
    )


def _coverage(payload: ReportPayload) -> str:
    rows = []
    counts = payload.module_counts()
    for result in payload.module_results:
        if result.error:
            status, why = '<span class="sev-critical">Failed</span>', result.error
        elif result.skipped:
            status, why = '<span class="sev-medium">Skipped</span>', result.skipped
        else:
            status, why = '<span style="color:var(--ok)">Ran</span>', ""
        rows.append(
            f"<tr><td><code>{_e(result.name)}</code></td><td>{status}</td>"
            f"<td>{counts.get(result.name, 0)}</td><td>{_e(why)}</td></tr>"
        )
    table = (
        "<table><thead><tr><th>Check</th><th>Status</th><th>Issues</th><th>Notes</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>"
        if rows
        else '<p class="muted">No checks ran.</p>'
    )
    stats = payload.walk_stats or {}
    scanned = stats.get("files_scanned")
    files = (
        f"<p>{_e(_plural(int(scanned), 'file'))} scanned.</p>" if scanned is not None else ""
    )
    notes = (
        '<h3 style="margin-top:18px">Notes</h3><ul class="notes">'
        + "".join(f"<li>{_e(n)}</li>" for n in payload.notes)
        + "</ul>"
        if payload.notes
        else ""
    )
    suppressed = (
        f"<p>{_e(_plural(payload.suppressed_count, 'finding'))} suppressed by a baseline "
        f"or an inline ignore comment.</p>"
        if payload.suppressed_count
        else ""
    )
    return f"{files}{table}{suppressed}{notes}"


def render(payload: ReportPayload, *, title: Optional[str] = None) -> str:
    """The whole report as one HTML document."""
    project = payload.scan_root.name or str(payload.scan_root)
    heading = title or f"Security scan: {project}"
    css_class, headline, explanation = _verdict(payload)
    counts = payload.severity_counts()

    tiles = "".join(
        f'<div class="tile{" zero" if not counts.get(sev) else ""}">'
        f'<b class="sev-{sev.label}">{counts.get(sev, 0)}</b><span>{sev.label.title()}</span></div>'
        for sev in _SEVERITIES
    )

    incomplete = ""
    if payload.scan_incomplete:
        parts = [f"{r.name} failed" for r in payload.errored_modules] + [
            f"{r.name} was skipped" for r in payload.skipped_modules
        ]
        incomplete = (
            f'<div class="notice"><b>Incomplete scan:</b> {_e("; ".join(parts))}. '
            f"See “What was checked” at the end for the reasons.</div>"
        )

    sections = []
    grouped = _group(payload.sorted_findings())
    for sev in _SEVERITIES:
        issues = grouped.get(sev)
        if not issues:
            continue
        places = sum(len(fs) for _, fs in issues)
        sections.append(
            f'<div class="sevhead"><h2 class="sev-{sev.label}">{sev.label.title()}</h2>'
            f'<span class="muted">{_e(_plural(len(issues), "issue"))}, '
            f"{_e(_plural(places, 'place'))}</span></div>"
            f'<p class="muted small">{_e(SEVERITY_MEANING[sev])}</p>'
            + "".join(_issue(rule_id, fs) for rule_id, fs in issues)
        )

    when = payload.finished_iso or payload.started_iso
    when_text = when.replace("T", " ").replace("Z", " UTC") if when else ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; img-src data:">
<meta name="referrer" content="no-referrer">
<title>{_e(heading)}</title>
<style>{_CSS}</style>
</head>
<body>
<main>
<div class="brandbar">{logo_svg()}<b>KARNAK</b><span>Security report</span></div>
<h1>{_e(heading)}</h1>
<p class="meta">{_e(when_text)}{" · " if when_text else ""}{_e(payload.tool_name)} {_e(payload.tool_version)}</p>
<div class="verdict {css_class}"><strong>{_e(headline)}</strong>{_e(explanation)}</div>
{incomplete}
<div class="tiles">{tiles}</div>
{"".join(sections)}
<h2>What was checked</h2>
{_coverage(payload)}
<footer>
<p>This report was produced by automated scanning. Findings marked “pattern matching” are
heuristic and should be confirmed by reading the code; a clean result does not prove the
code is secure. Credentials are never shown in full: only the first and last characters
and the length.</p>
</footer>
</main>
</body>
</html>
"""
