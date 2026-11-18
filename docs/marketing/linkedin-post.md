# LinkedIn post: Karnak v0.2.0 launch

Images, in upload order: `karnak-linkedin-hero.png` (or `-hero-square.png`),
`karnak-linkedin-features.png`, `karnak-linkedin-app.png`, `karnak-linkedin-report.png`.
`karnak-linkedin-site.png` shows the website, which is not live yet; caption it "coming soon".

---

**Every system has a flaw. I built a tool that finds it first.** 🔍

Meet **Karnak**, a security scanner for codebases. Point it at a project and it reads the code the way an attacker would, then tells you in plain English what it found and how to fix it.

What it catches:
🔑 Leaked API keys, tokens, passwords and private keys (always shown masked)
🕰️ Secrets you deleted that are still sitting in your git history
⚠️ Risky code: command injection, unsafe deserialisation, disabled TLS checks
📁 Files that should never be committed: .env files, keystores, database dumps
⚙️ CI/CD problems: GitHub Actions that run attacker-controlled text, Docker images running as root
📦 Dependencies with known vulnerabilities

What I'm proudest of:
✅ **Accuracy over alarm.** I cut false alarms on real-world projects by 74% (468 → 120 findings), measured against 17 public codebases.
✅ **No terminal needed.** Double-click apps for Windows, macOS and Linux, plus a browser app.
✅ **A report you can hand to a client:** one clean page with a verdict, every issue, and the fix for each.
✅ **Zero dependencies.** It runs on plain Python, so it works even on locked-down machines.

It's **Fair Source**: the code is public, and you can use it on your own projects, your company's, or a client's. Each version becomes fully open source two years after it's released.

v0.2.0 is out now. Download it, try it on your own code, and tell me what it finds 👇
https://github.com/celestial-zenny/Karnak

#CyberSecurity #AppSec #FairSource #DevSecOps #Python

---

Notes: the 74% figure is from before the CI/CD checks were added; those added real
findings, not false alarms. v0.2.0 itself was released under Apache 2.0; Fair Source
(FSL-1.1-ALv2) applies from the next version.
