# Work done: handoff for the next Claude session

Read this first, then `RESUME.md` (older, deeper engineering notes) and `README.md`.
Last updated 2026-11-16.

## What Karnak is

A zero-dependency (Python stdlib only) security scanner for codebases: secrets, risky code
patterns, vulnerable dependencies, committed sensitive files, secrets in git history, and
CI/Docker problems. Output: terminal, JSON, SARIF, and a plain-English HTML report. It ships
as a CLI (`karnak`), a local browser app (`karnak ui`), double-click apps (Windows/macOS/
Linux) and a hosted website (`karnak web`). Package `karnak_scan`, repo
`celestial-zenny/Karnak` (renamed from `codereconz`; the old name redirects). Apache 2.0.

**Owner's direction:** a tool for pentesters and consultants first; a paid online scanner
for people who build apps with AI tools later. Owner is often on a phone: keep replies short
and plain, avoid jargon, and say what they need to do in numbered steps.

## State of the code (PRs #3 and #4 are merged into `main`; PR #5 is open)

| Area | Where | Notes |
|---|---|---|
| Scanner modules | `karnak_scan/modules/` | `secrets`, `patterns` (Python AST plus regex packs), `deps` (OSV.dev), `artifacts`, `githist`, `cicd` |
| Hardened git | `karnak_scan/core/git.py` | Every git call disables fsmonitor/hooks/textconv/ext-diff (a hostile repo could otherwise run code). `clone_https` is https only |
| Reports | `karnak_scan/report/` | `terminal`, `json_out`, `sarif`, `html` (self-contained, CSP forbids scripts, everything escaped) |
| Local app | `karnak_scan/ui.py` | `karnak ui`: loopback only, token, Host/Origin checks, Quit, heartbeat, idle shutdown |
| Double-click app | `karnak_scan/app.py`, `packaging/`, `.github/workflows/app.yml` | PyInstaller per OS; `packaging/check_app.py` smoke-tests each build |
| Website | `karnak_scan/web/server.py`, `brand.py`, `Dockerfile`, `fly.toml`, `.github/workflows/web.yml` | Public github.com repos only, quotas, clones deleted, reports expire in 1h |
| Brand | `karnak_scan/web/brand.py` | "Fault line": obsidian/bone, jade (#3DDC97) crack glow, violet (#8B5CF6) shards, split-diamond logo, animated canvas crystal background (`BACKGROUND_JS`) |
| Version | `pyproject.toml`, `karnak_scan/__init__.py` | 0.2.0 |

**PR #5** (branch `ccr-411742fd-712r8i`) is open and green: it lets a release published on
GitHub's website build and attach the apps. This file and the restyle ride on the same PR,
because sessions can only push to that one branch. Merge it before publishing v0.2.0.

Design note: the owner named it after Marvel's Karnak (who sees the flaw in everything).
Use the **concept** only. Never use Marvel's character likeness, costume, Inhumans name or
art: that is an IP risk for a commercial product. The owner has been told this.

## Open items, in priority order

1. **Merge PR #5, then publish v0.2.0 (owner actions, not yet done).** On GitHub: Releases, Draft a new
   release, new tag `v0.2.0` on `main`, Publish. `app.yml` then builds, tests and attaches
   the three apps (PR #5 made this work from the website). That path has never run for
   real, so after it runs, check the release has `Karnak-windows.exe`,
   `Karnak-macos.zip` and `Karnak-linux.tar.gz`.
2. **Restyle the desktop app (`karnak ui`) and the HTML report in the Fault line brand.**
   In progress in the session that wrote this file; see the bottom section for status.
3. **Deploy the website**: the owner must do it (`fly launch --copy-config --no-deploy`,
   `fly deploy`). No hosting account is available to Claude sessions.
4. **Phase 3**: publish as a GitHub Action and on PyPI (`karnak-scan`).
5. Later: code signing (Apple $99/yr plus a Windows certificate), the paid online product.

## How to work on it

- Tests: `for f in dev/smoke*.py; do python3 $f; done` (12 suites; each prints PASS/FAIL).
  Run on 3.9 too (`uv python install 3.9`, then `$(uv python find 3.9)`); CI runs 3.9/3.11/3.13.
- Noise benchmark: `python3 dev/corpus.py --top 15` (17 pinned public repos; the first run
  clones them to `~/.cache/karnak_scan/corpus`; `--update` accepts new counts). A rise on a
  "real" project is a regression unless every new finding is genuine.
- Every fix in this project comes with a smoke case that fails without it, and security
  checks are mutation-tested (break the rule, confirm the suite fails, restore).
- UI changes: check in headless Chromium. Use Playwright from npm with
  `executablePath: '/opt/pw-browsers/chromium'` (no Python Playwright here). Screenshot at
  1280px and 390px wide, and check for page errors and external requests.
- Never print a credential in full anywhere. Masking helpers live in `core/redact.py`
  (`mask`, `splice_mask` (positional), `snippet_through_marker` for PEM keys).

## Environment gotchas (Claude Code cloud sessions)

- **git push only works to the session's designated branch.** Pushing a tag returned 403,
  so the owner publishes releases (see item 1).
- osv.dev is blocked by the sandbox proxy, so `deps` shows "failed" locally. Expected.
- No Docker daemon; `.github/workflows/web.yml` builds and probes the image in CI instead.
- The Claude GitHub App is not installed on the repo, so PR events don't reach sessions.
  Check PRs by hand (`get_check_runs`). GitHub API calls must use repo name `codereconz`
  (session scope); some calls redirect to `Karnak` and are refused.
- GitGuardian scans every commit in a PR; never put a credential-shaped literal in source.
  Build test values at runtime (`"Tr0ub4dor" + "-and-3"`), as the smoke suites do.

## Restyle progress (session of 2026-11-16)

**Done** (on PR #5's branch):
- `karnak ui` (desktop app page in `karnak_scan/ui.py`): always-dark Fault-line palette,
  split-diamond logo and wordmark, the canvas crystal at intensity 0.55 behind a scrim.
  The page template gets `{{LOGO}}` and `{{BG_JS}}` filled from `web/brand.py` at serve time.
- HTML report (`karnak_scan/report/html.py`): Karnak logo bar, jade accent (#0B6E46 in
  light mode, 6.3:1 on white), obsidian dark mode. It stays light/dark and printable,
  because it is a client deliverable. `dev/smoke_report.py` now allows exactly the one
  logo `<svg>`, and still fails if escaping is removed.
- All 12 suites pass on 3.9 and 3.13. Checked in Chromium: no page errors, no external
  requests.

**Not done / ideas:** the desktop app's tagline still uses the old wording (could adopt
"Every system has a flaw"); terminal output has no brand colours; no app icon file for the
PyInstaller builds yet (would need an .ico/.icns made from the logo).
