# Work done: handoff for the next Claude session

Read this first, then `RESUME.md` (older, deeper engineering notes) and `README.md`.
Last updated 2026-11-18 (license change and LinkedIn launch copy).

## What Karnak is

A zero-dependency (Python stdlib only) security scanner for codebases: secrets, risky code
patterns, vulnerable dependencies, committed sensitive files, secrets in git history, and
CI/Docker problems. Output: terminal, JSON, SARIF, and a plain-English HTML report. It ships
as a CLI (`karnak`), a local browser app (`karnak ui`), double-click apps (Windows/macOS/
Linux) and a hosted website (`karnak web`). Package `karnak_scan`, repo
`celestial-zenny/Karnak` (renamed from `codereconz`; the old name redirects). License: FSL-1.1-ALv2 ("Fair Source")
from after 0.2.0; 0.2.0 and earlier stay Apache 2.0 (see NOTICE). Say "source-available"
or "Fair Source", not "open source", in copy.

**Owner's direction:** a tool for pentesters and consultants first; a paid online scanner
for people who build apps with AI tools later. Owner is often on a phone: keep replies short
and plain, avoid jargon, and say what they need to do in numbered steps.

## State of the code (all merged into `main`: PRs #1 to #10)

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

**Released: v0.2.0** (2026-11-16), https://github.com/celestial-zenny/Karnak/releases/tag/v0.2.0
with `Karnak-windows.exe`, `Karnak-macos.zip` and `Karnak-linux.tar.gz` attached by
`app.yml`. It was published from GitHub's website; the release-published path worked first
time (both the tag-push and release runs passed, and the second re-uploaded with
`--clobber`). The website's Download buttons point at `releases/latest/download/...`, so
they now work.

To release next time: bump `version` in `pyproject.toml` and `__version__` in
`karnak_scan/__init__.py` (the release job refuses a tag that doesn't match), merge, then
Releases, Draft a new release, new tag `vX.Y.Z` on `main`, **Publish release** (not
"Save draft": a draft creates no tag, so nothing runs).

Design note: the owner named it after Marvel's Karnak (who sees the flaw in everything).
Use the **concept** only. Never use Marvel's character likeness, costume, Inhumans name or
art: that is an IP risk for a commercial product. The owner has been told this.

## License (changed 2026-11-17, PR #10)

- `LICENSE` is the official FSL-1.1-ALv2 (Functional Source License, "Fair Source") template,
  copyright Ekuma Kelechi Azubuike (the owner). Anyone may use, change and share it for any
  purpose except a competing product or service; each version becomes Apache 2.0 on its
  second anniversary.
- v0.2.0 and earlier were released under Apache 2.0 and stay that way (see `NOTICE`). FSL
  applies from the next release.
- Updated to match: `pyproject.toml` (`license = { text = "FSL-1.1-ALv2" }`), the README's
  License section, and the website footer and copy in `karnak_scan/web/server.py`.
- In any copy, say "Fair Source" or "source-available", never "open source".

## Marketing: LinkedIn launch (`docs/marketing/`)

- `linkedin-post.md`: the short post, ready to paste. `linkedin-article.md`: the long-form
  article ("Every System Has a Flaw. Here's Why I Built a Tool to Find It First."), with
  image placements marked.
- Images (made at 2x: 2400px wide, the square ones 2160px): `karnak-linkedin-hero.png` (cover),
  `-hero-square.png`, `-features.png`, `-app.png`, `-report.png`, `-site.png` (the
  website; it's not live yet, so call it "coming soon").
- Copy rules from the owner: don't mention the old name (coderecon/codereconz) and don't
  call it open source. Facts the copy uses: 74% fewer false alarms (468 to 120 findings on
  the healthy projects of the 17-repo corpus, measured before the cicd check was added), more
  than 40 kinds of secret (47 rules in `rules/secrets.json`), and the self-found leaks
  (PEM key bodies, short passwords, hostile-repo git hooks).
- To redo images: the HTML sources and the Playwright script (`li.js`) lived in the
  session scratchpad and are gone. Rebuild from the brand in `web/brand.py` and screenshots
  of `karnak ui`, the HTML report and `karnak web` taken in Chromium.

## Open items, in priority order

1. ~~Publish v0.2.0~~: **done** 2026-11-16 (see above).
2. ~~Restyle the desktop app and the HTML report~~: **done** (PR #6; see the bottom section).
3. **Deploy the website**: the owner must do it (`fly launch --copy-config --no-deploy`,
   `fly deploy`). No hosting account is available to Claude sessions. Walk them through it
   step by step; they are on a phone and need a computer for this.
4. **Phase 3**: PyPI publishing is set up (`.github/workflows/pypi.yml`, trusted publishing,
   no stored token; runs on every published release, or by hand). The owner does a one-time
   pending-publisher setup on pypi.org (owner celestial-zenny, repo Karnak, workflow
   pypi.yml, environment pypi), then runs the workflow once to upload 0.2.0. Still to do:
   the GitHub Action.
5. Later: code signing (Apple $99/yr plus a Windows certificate), an app icon for the
   builds, the paid online product.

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
