# Karnak


Security reconnaissance for codebases. Finds hardcoded credentials, dangerous code
patterns, known-vulnerable dependencies, files that should never have been committed,
secrets deleted from the code but still in git history, and risky CI/CD setups. It
reports them to your terminal, to JSON, to SARIF for GitHub code scanning, or to a
plain-English HTML report you can hand to a client. Prefer not to use a terminal?
`karnak ui` runs it as a page in your browser.

Runs on the Python standard library alone. No install of anything else required.

> **Status: alpha (0.2.0), and honest about it.** The codebase scanner works end to end
> and is what you should try. The live-probing phase is gated, refuses to run, and has
> no modules behind it yet. See [What works today](#what-works-today) and the
> [roadmap](#roadmap) before you judge it.

```
$ karnak code .

  high      high       pattern.python.os-system   patterns · via ast (parsed code)
    Command executed through a shell
    deploy.py:14:5
      os.system("rsync -a " + target)
    fix: Use `subprocess.run([...])` with an argument list and no shell.

  high      high       secret.aws.access-key-id   secrets · via regex (heuristic)
    AWS access key ID
    config/settings.py:8:22
      AWS_KEY = "AKIA...LE (20 chars)"
    fix: Deactivate the key in IAM immediately, then remove it from the file and from
    git history. Use IAM roles or a credential provider chain instead of static keys.
```

## Install

Python 3.9 or newer.

```bash
pip install karnak-scan
```

That gives you the `karnak` command. To install from source instead:

```bash
git clone https://github.com/celestial-zenny/karnak.git
cd karnak
pip install .
```

Or run it straight from a clone without installing:

```bash
python3 -m karnak_scan.cli code /path/to/project
```

Two optional extras, both with working fallbacks:

```bash
pip install 'karnak-scan[pretty]'   # rich tables instead of the plain ANSI renderer
pip install 'karnak-scan[yaml]'     # load YAML-authored custom rule packs (bundled packs are JSON)
```

## No terminal? Use the app

**Download it.** Each [release](https://github.com/celestial-zenny/Karnak/releases) has a
ready-to-run app; nothing else to install, not even Python. The latest is
[v0.2.0](https://github.com/celestial-zenny/Karnak/releases/tag/v0.2.0).

| System | Download | First launch |
|--------|----------|--------------|
| Windows | `Karnak-windows.exe` | Windows SmartScreen may warn about an unrecognised app: **More info → Run anyway**. A small window shows the link; closing it stops Karnak. |
| macOS | `Karnak-macos.zip` | Unzip, then **right-click Karnak → Open → Open** the first time (macOS blocks apps from unidentified developers on a plain double-click). |
| Linux | `Karnak-linux.tar.gz` | `tar xzf Karnak-linux.tar.gz && ./Karnak` |

The warnings appear because the app is not yet code-signed, which needs a paid Apple
Developer account and a Windows signing certificate. The builds are made in public by
`.github/workflows/app.yml` from this repository's source.

Double-click it and it opens in your browser at your home folder. **Quit** in the page
stops it, and it also stops by itself 15 minutes after the page is closed. Given
arguments, the same file is the full command line: `Karnak-windows.exe code . --html report.html`.

**Or, with Python installed:**

```bash
karnak ui
```

This opens Karnak in your web browser. Pick a project folder, press **Scan**, and
read the results as plain-English cards, each with how to fix it. **Download report**
saves the same page as a single HTML file you can email or print to PDF.

Everything runs on your computer: the app only accepts connections from this machine,
and your code is never uploaded. The one thing sent anywhere is the optional dependency
check, which sends package names and versions (not code) to OSV.dev; untick it to skip.

## Online scanner (`karnak web`)

A website where anyone can paste a **public** GitHub repository and get the same report
in the browser, with downloads. It is not hosted anywhere yet; you can run it yourself.
It is built for strangers to use:

- Only `github.com/owner/repo` is accepted; the clone URL is rebuilt from those two
  names and git is restricted to https, so no input can reach another host or the disk.
- Per-client hourly quota, a worker pool and queue limit, a clone timeout and size cap.
- The clone is deleted as soon as the scan ends; reports live in memory for an hour.
- No cookies or accounts; strict CSP with per-response script nonces.

Run it locally with `karnak web`, or deploy the included container:

```bash
fly launch --copy-config --no-deploy   # once: pick a unique app name in fly.toml
fly deploy
```

Settings are environment variables: `KARNAK_WORKERS`, `KARNAK_SCANS_PER_HOUR`,
`KARNAK_MAX_REPO_MB`, `KARNAK_CLONE_DEPTH`, `KARNAK_CLIENT_IP_HEADER` (set to the header
your proxy puts the real client address in, e.g. `Fly-Client-IP`; never trust it
otherwise), `KARNAK_HSTS=1` behind TLS.

## Usage

```bash
karnak code .                        # scan the current directory
karnak code . --json report.json     # machine-readable report
karnak code . --sarif recon.sarif    # upload to GitHub code scanning
karnak code . --html report.html     # a self-contained report for a client or a manager
karnak code . -v                     # show every finding, not just a summary
karnak rules --search sql            # what does it actually look for?
```

Exit codes are built for CI:

| Code | Meaning |
|------|---------|
| `0`  | clean, or nothing at or above `--fail-on` |
| `1`  | a finding at or above `--fail-on` survived (default: `high`) |
| `2`  | the tool itself errored, or a module failed |

`2` outranks `1` on purpose. An incomplete scan must never report "found things" as if
the scan were whole.

### Proxies: Burp, client networks, corporate CI

Network traffic (today, only OSV.dev lookups for `deps`) goes direct unless you name a
proxy. An ambient `HTTPS_PROXY` is deliberately ignored, so a scan never sends data
somewhere you did not choose.

```bash
karnak code . --proxy http://127.0.0.1:8080 --ca-bundle burp-ca.pem   # through Burp
karnak code . --proxy "$HTTPS_PROXY"                                  # corporate CI
```

`--ca-bundle` *adds* a CA to the system trust store, for an intercepting proxy.
Certificate verification is never switched off. Proxy passwords are masked in every
report and error.

### Tests, fixtures, docs and examples

Code patterns and generic secrets (`password = "..."`, JWTs, `user:pass@` URLs) found in
test, fixture, doc and example paths are **hidden by default and always counted**: the
report says how many, and `--include-tests` shows them. Vendor-format credentials
(`AKIA...`, `ghp_...`, `xoxb-...`) and private keys are reported wherever they are,
because real ones leak through test files constantly.

Test paths are recognised by name (`tests/`, `spec/`, `fixtures/`, `docs/`, `examples/`,
`test_*.py`, `*.spec.ts`, ...). A production file that happens to be named like a test is
hidden too; on an assessment where that matters, pass `--include-tests`.

### Adopting it on a codebase that already has findings

Record what's there today, then fail the build only on what's new:

```bash
karnak baseline -o karnak-baseline.json .
karnak code . --baseline karnak-baseline.json
```

Baselines omit code snippets by design, so a committed baseline can never carry a
credential.

To silence one finding in place, on its line or the line above:

```python
password = get_from_vault()  # karnak:ignore[secret.generic.password]
```

Suppression fails closed. If a file can't be re-read, or a finding has no line, it is
**kept** with a note rather than dropped.

### CI example

```yaml
- run: pip install git+https://github.com/celestial-zenny/karnak.git
- run: karnak code . --sarif recon.sarif --baseline karnak-baseline.json
- uses: github/codeql-action/upload-sarif@v3
  if: always()
  with:
    sarif_file: recon.sarif
```

## What works today

**Working, and dogfooded on this repo:**

- **`secrets`** — hardcoded credentials, API tokens, private key material.
- **`patterns`** — 183 checks total: **26 real AST checks** for Python and **157 regex
  rules** across generic, JavaScript, IaC, scripting, and compiled-language packs.
- **`deps`** — dependency manifests resolved against [OSV.dev](https://osv.dev)
  advisories, with an on-disk cache. `--offline` skips it *with a recorded reason*
  rather than silently passing. `--proxy` routes it through Burp or a corporate proxy.
- **Reporting** — terminal, JSON, SARIF 2.1.0 (with `security-severity`,
  `partialFingerprints`, and `executionSuccessful`, which is what GitHub actually reads),
  and HTML: one self-contained file with a plain-English verdict, repeated findings
  grouped into one issue, and the fix beside each. It makes no network requests and
  forbids scripts, so it is safe to open on an air-gapped machine or send to a client.
- **`karnak ui`** — the same scan and report in a local browser page, for people who do
  not use a terminal. Loopback only, token-protected, nothing uploaded.
- **Double-click app** — `karnak ui` packaged for Windows, macOS and Linux, built and
  smoke-tested in CI. No Python needed.
- **`karnak web`** — a self-hostable scanner site for public GitHub repositories.
- **Baselines and inline suppression.**
- **`artifacts`** — files that should never be committed: `.env`, private keys and
  keystores, Terraform state, `.npmrc`/`.pypirc`/`.netrc`/`.git-credentials` with
  credentials, shell histories, database dumps, backups. Uses `git ls-files`, so files
  force-added past `.gitignore` are caught, and warns about sensitive files that are not
  committed yet but not ignored either. `.env` findings name the variables, never values.
- **`githist`** — secrets that were deleted from the code but are still in git history.
  They look fixed, are in every clone, and are rarely rotated. The added lines of the
  last `--history-depth` commits on every branch go through the same secret rules;
  anything still in the code is left to `secrets`, so each key is reported once, at the
  commit that introduced it.
- **`cicd`** — GitHub Actions workflows: untrusted event text (issue titles, PR
  branch names, comment bodies) pasted into `run:` or `script:` bodies, critical on
  privileged triggers; `pull_request_target` workflows that check out the PR's code;
  third-party actions on a tag or branch instead of a commit (one finding per action);
  `write-all` tokens; re-enabled unsafe commands. Dockerfiles: final stage running as
  root, unpinned base images, secrets in `ENV`/`ARG` (masked), `ADD` of a URL without a
  checksum.

`artifacts` and `githist` run git with the repository's own hooks, diff drivers,
textconv filters and fsmonitor disabled, so scanning an untrusted repository cannot
execute code from its `.git/config`.

**Not built yet:**

- `surface` (route extraction, unauthenticated state-changing endpoints)
- `live/` (DNS, certificate transparency, TCP connect, TLS, HTTP headers). The CLI
  surface exists and the authorization gate is implemented and tested, but there are no
  probe modules behind it. `karnak live` will refuse to do anything useful.
- A committed clean-code fixture. Noise is measured instead by `dev/corpus.py` (below);
  **expect some noise** while it comes down. Current smoke coverage: 12 suites, all passing.

## Roadmap

Karnak is aimed at pentesters and security consultants first; a paid scan service for
AI-built apps comes later.

| Phase | What | State |
|-------|------|-------|
| 1. Trust | Noise brought down on real code (`dev/corpus.py`), missed secrets fixed, `--proxy` / `--ca-bundle` | **Done** |
| 2. Checks and deliverables | `artifacts`, `githist`, `cicd`; HTML report; `karnak ui`; double-click app; `karnak web` | **Mostly done.** Left: the `surface` module |
| 3. Free release | Publish v0.2.0 with the apps (**done**); a GitHub Action; a PyPI package | **In progress** |
| 4. Paid product | Hosted scanning service | Later |

The gated `live/` probes (DNS, certificate transparency, TCP connect, TLS, HTTP headers)
are planned too. The bundled stdlib DNS resolver is the largest single piece left.

## Design invariants

These are the rules the code holds itself to. If you find a violation, that's a bug
worth reporting.

- **Zero required dependencies.** stdlib only, so it can be dropped onto a host where
  you can't install anything. This is why DNS will be a bundled resolver rather than
  dnspython.
- **Severity and confidence stay separate.** Collapsing them into one number is what
  gets scanners muted.
- **No credential is ever printed in full** — not to the terminal, JSON, SARIF, or logs.
  Everything is `AKIA...LE (20 chars)`.
- **No network validation of secrets by default.** Validating a key means transmitting
  it to a third party. `--verify-secrets` is opt-in and says so.
- **Regex rules are labeled heuristic.** Python gets a real AST; other languages get
  regex, and every finding declares which one found it. Honesty over apparent
  capability.
- **Skips are always reported with a reason.** A scanner that silently does nothing is
  worse than one that errors, because it reports success.

## Live probing, and why it's gated

`karnak live` requires `--authorized` and a non-empty `--scope`, refuses out-of-scope
hosts, and refuses reserved and cloud-metadata IP ranges *before any socket opens* —
including when a metadata IP is passed in `--scope` explicitly. Every host and port
touched can be appended to an `--audit-log`.

Only scan things you own or have written permission to test.

## Running tests

Karnak has no test dependencies: each suite in `dev/` is a plain Python script that
builds its own fixtures, runs the real scanner against them, and exits non-zero on the
first failure. Run all 12 suites from the repository root:

```bash
for s in dev/smoke*.py; do python3 "$s" || exit 1; done
```

Or run one suite on its own, for example `python3 dev/smoke_patterns.py`. What each suite
covers:

| Suite | Checks |
| --- | --- |
| `smoke.py` | End-to-end walk and secret detection, masking, near-miss rejection |
| `smoke_patterns.py` | Python AST checks, regex rules, confidence cap, comment filter |
| `smoke_report.py` | Terminal, JSON, SARIF and HTML output; no credential leaks; XSS escaping |
| `smoke_suppress.py` | Baselines and inline `karnak:ignore`; fails closed |
| `smoke_noise.py` | Test and fixture paths hidden and counted |
| `smoke_deps.py` | Lockfile parsing and OSV vulnerability lookups |
| `smoke_httpcache.py` | HTTP client, proxy and CA handling, SQLite cache |
| `smoke_artifacts.py` | Committed keys, `.env` files and other sensitive artifacts |
| `smoke_githist.py` | Secrets deleted from the tree but still in git history; hardened git calls |
| `smoke_cicd.py` | GitHub Actions and Dockerfile checks |
| `smoke_ui.py` | Local `karnak ui` server security (token, Host check, CSP) |
| `smoke_web.py` | Hosted `karnak web` scanner limits and input validation |

Requires Python 3.9 or newer.

## Measuring noise

`dev/corpus.py` scans 17 pinned public repositories, ten ordinary projects (Django, Flask,
Express, Gin, ...) and seven deliberately vulnerable training apps (Juice Shop, WebGoat,
DVWA, ...), and diffs per-rule counts against `dev/corpus_baseline.json`. Findings on the
ordinary projects are nearly all noise, so a rise there fails the run; a fall on a
training app is flagged for explanation as possible lost recall.

```bash
python3 dev/corpus.py --top 15        # first run fetches each repo at its pinned commit
python3 dev/corpus.py --rule mark-safe   # every hit for one rule, to judge it by eye
```

## Feedback

Alpha software, and the noise floor is the thing I most need data on. Useful reports:

- **False positives.** The rule id, and the line it fired on. This is the most valuable
  thing you can send.
- **False negatives.** Something real it walked straight past.
- **Crashes.** The command, and the traceback.

The scanner on this repo currently reports findings against its own rule-definition
JSON and its deliberately-vulnerable smoke fixtures in `dev/`. That's expected: those
files contain planted, non-live example credentials (`AKIAIOSFODNN7EXAMPLE` and
friends) so the detectors have something to catch.

## License

Karnak is **Fair Source**, under the
[Functional Source License 1.1 (FSL-1.1-ALv2)](https://github.com/celestial-zenny/Karnak/blob/main/LICENSE).
In plain words:

- **You can** read, use, modify and share it, for any purpose except competing with
  Karnak: scan your own code, your company's code, or a client's code as part of a
  pentest or audit.
- **You can't** use it to offer a competing product or service, such as another hosted
  code scanner built on Karnak.
- **Every version becomes Apache 2.0 two years after its release**, with no restrictions.

Versions up to and including 0.2.0 were released under Apache 2.0 and stay that way. See
[NOTICE](https://github.com/celestial-zenny/Karnak/blob/main/NOTICE).
