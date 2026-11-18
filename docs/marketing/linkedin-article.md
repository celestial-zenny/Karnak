# Every System Has a Flaw. Here's Why I Built a Tool to Find It First.

*Cover image: `karnak-linkedin-hero.png`. Suggested in-article images are marked below.*

---

Most security incidents don't start with a genius hacker. They start with something small and
ordinary: an API key pasted into a config file "just for now". A `.env` file that slipped into
a commit. A password that someone deleted from the code, without realising it still sits in
the project's history, where anyone who downloads the code can recover it in seconds.

I wanted a tool that catches those things before an attacker does, and explains them in a
way anyone on the team can act on. So I built one. It's called **Karnak**, and version 0.2.0
is out now.

## What Karnak does

You point Karnak at a codebase, and it reads the code the way an attacker would. Then it
tells you, in plain English, what it found and exactly how to fix each problem.

It looks for six kinds of weakness:

- **Leaked secrets.** More than 40 kinds of API key, token, password and private
  key. Karnak never shows a secret in full, only enough characters to recognise it.
- **Secrets that were deleted but aren't gone.** If a key was removed from the code but is
  still in the git history, every copy of the project still contains it. Karnak finds these
  and tells you which change introduced them, because the only real fix is to cancel the key.
- **Risky code.** Patterns attackers love: command injection, unsafe handling of untrusted
  data, disabled security checks, database queries built from raw text.
- **Files that should never be committed.** Environment files, keystores, infrastructure
  state files, database dumps, shell histories.
- **Pipeline problems.** Automated build workflows that can be tricked into running a
  stranger's commands, and containers that run with full admin rights.
- **Vulnerable dependencies.** Third-party packages with known security holes, checked
  against the free OSV.dev database.

*[Image: `karnak-linkedin-features.png`]*

## Lesson 1: The real enemy is noise

The hardest part of building a security scanner isn't finding problems. It's not crying wolf.

A scanner that flags hundreds of "issues", most of them harmless, trains people to ignore it.
And once a tool is ignored, it might as well not exist.

So I measured. I ran Karnak against 17 well-known public codebases: popular frameworks that
are well maintained, and deliberately vulnerable training apps that are full of real
problems. Every change I made was judged by one question: did it reduce false alarms on the
healthy projects, without losing real findings in the vulnerable ones?

The result: **false alarms on the healthy projects dropped by 74%**, from 468 findings to
120, while the real problems in the training apps were still caught. Along the way I also
found places where the scanner was missing real secrets, such as passwords stored under
names like `DB_PASSWORD`, which are among the most common, and fixed those too.

## Lesson 2: A security tool can itself be a security risk

This was the most humbling part of the project.

While testing Karnak against real code, I found that it had problems of its own:

- In one case, when a private key was stored on a single line, the scanner's report printed
  the key itself, the very thing it was supposed to protect.
- Very short passwords slipped past its masking and appeared in full.
- Most surprising of all: simply *reading* a malicious project with standard developer tools
  can make your computer run commands that the project's author planted. For a tool designed
  to inspect code you don't trust, that's unacceptable.

All three are fixed, and each has a test that fails if the problem ever comes back. The
lesson I took away: if you build tools that handle sensitive things, attack your own tool
first. Assume the input is hostile, and check that your safeguards actually work, by
deliberately breaking them and confirming your tests notice.

## Lesson 3: Meet people where they are

Security tools are usually built for security engineers, people comfortable in a terminal.
But the people who most need a scan often aren't: a founder shipping an app built with AI
tools, a small team without a security hire, a consultant handing results to a client.

So Karnak comes in several forms:

- **Double-click apps** for Windows, macOS and Linux. Download one file, open it, pick a
  folder, press Scan. Nothing to install, and your code never leaves your computer.
- **A report you can hand to a client**: one clean page that opens with a plain-English
  verdict, groups repeated issues together, and puts the fix right next to each problem.
- **A command-line tool** for engineers, with output for automated pipelines and GitHub's
  code scanning.

*[Image: `karnak-linkedin-app.png`]*

*[Image: `karnak-linkedin-report.png`]*

It also has **zero dependencies**: it runs on plain Python and nothing else. That makes it
easy to run on locked-down machines, and it means there's no chain of third-party packages
that could be compromised.

## Why Fair Source

Karnak is **Fair Source**. The code is public: anyone can read it, use it on their own
projects, their company's code, or a client's code. What you can't do is take it and sell a
competing product built on it. And every version becomes fully open source two years after
its release.

For a security tool, being able to read the code matters. You should be able to see exactly
what a scanner does with your code. Fair Source keeps that openness while protecting the
work that went into building it.

## What's next

- **An online scanner**: paste a public GitHub link and get the report in your browser,
  with nothing to download. It's built and being prepared for launch.
- **A GitHub Action**, so any project can run Karnak automatically on every change.
- **Code signing**, so the desktop apps open without security warnings.

## Try it

Karnak 0.2.0 is out now. Download it, run it on your own code, and tell me what it finds.
I'm especially interested in false alarms: every one helps make the tool better.

👉 https://github.com/celestial-zenny/Karnak

Every system has a flaw. Better that you find it first.

#CyberSecurity #AppSec #FairSource #DevSecOps #Python
