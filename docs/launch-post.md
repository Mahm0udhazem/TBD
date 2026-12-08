# Launch kit

Three posts and one submission, written to be pasted as they are. You post them
yourself, from your own account: every community below requires the author to
show up in the thread, and awesome-selfhosted requires the submission to come
from a person, not a machine.

Read the last section before you post anything. Two of the four are not ready
yet, and one of them will be rejected if you send it today.

## Before you post

1. Merge the README, CONTRIBUTING, templates and SECURITY.md from this kit.
2. File the seven issue drafts in `docs/issues/` with their labels, so "good
   first issue" in the README points at something real.
3. Regenerate the screenshots if you bumped the version: the sidebar shows it.
   `python scripts/capture_previews.py --demo`
4. Check `python TBD.py --version` reports the version you are announcing. The
   kit commit bumps `core/version.py` to 2.1.1, so this is only a check.

## r/selfhosted

**Title:** TBD: offline endpoint defense for small servers, no cloud and no
telemetry (GPL-3.0, Python)

**Body:**

> I run a couple of small VPS boxes and never found an endpoint tool that would
> fit on them, so I wrote one. TBD is a Python daemon that watches for the
> things that actually happen to a small server: a shell spawned by a document
> reader, a canary file in your home folder changing, a new autostart entry, a
> thousand failed SSH logins from one address.
>
> What it does, in plain terms:
>
> - Plants decoy files in the folders you choose. If one changes or disappears,
>   it names the process that wrote the most since the last sample, and ends it
>   if you left auto-kill on.
> - Scores processes on command line and parent lineage, and flags outbound
>   connections to backdoor ports or from script hosts.
> - Reports new autostart entries on Windows, Linux and macOS.
> - Quarantines a matching file, and puts it back at its original path if you
>   decide it was a false positive.
> - Manages its own firewall rules (Windows NetSecurity, Linux iptables, macOS
>   pf) and bans an address that keeps failing to log in.
> - Runs headless with one dependency, or with a desktop interface if you want
>   one. Same engines either way.
>
> What it is not: not a kernel driver, not a signature vendor, and not an
> antivirus replacement. Detections are scored heuristics plus a small local
> signature set. Detection only is the default: it reports a hit and does not
> kill or quarantine anything unless you pass --autokill, because a false
> positive that ends a production process is worse than the threat it guessed
> at. The README has a Limits section that says where the other edges are, and I
> would rather you read that than be surprised.
>
> Install, headless:
>
> ```
> git clone https://github.com/Mahm0udhazem/TBD.git
> cd TBD
> python3 -m venv .venv && .venv/bin/pip install psutil
> .venv/bin/python TBD.py doctor
> ```
>
> `doctor` tells you what your host can and cannot back before you trust it with
> anything.
>
> I am looking for contributors. There are scoped issues with the files and the
> acceptance criteria written in them, including two that need hardware I do not
> have (a Mac for the pf anchor, and an IPv6 network). If you run it and find a
> place where the README promises more than the code does, that is a bug I want
> to hear about.
>
> https://github.com/Mahm0udhazem/TBD

## Hacker News

**Title:** Show HN: TBD, offline endpoint defense for small servers

**First comment, posted by you right after the link:**

> Author here. TBD started as one question: what can a 512 MB VPS afford to run
> that still notices a ransomware-style sweep, an Office document spawning a
> shell, or a new autostart entry?
>
> The answer is five small shields in one Python process, all local, no account,
> no telemetry:
>
> - canary decoys per folder, with write attribution through io counters
> - process scoring on command line and up to four ancestors
> - connection heuristics for backdoor ports and script hosts
> - an autostart watcher for Run keys, the Startup folder, autostart and
>   LaunchAgents
> - a quarantine vault that verifies the hash on restore
>
> Plus firewall control that only touches rules it created, a brute-force guard
> over the auth log, and a headless mode that imports no Qt.
>
> The parts I would push back on if someone else wrote them: the process and
> connection checks are userland polling, so a rootkit that hides from psutil is
> invisible; the signature set is tiny on purpose; killing is opt-in, so the
> default install reports and does nothing else; and the blocklist sync needs an
> abuse.ch Auth-Key since their file exports went behind one in October. All of
> that is in the README's Limits section rather than in a footnote.
>
> Two things I measured instead of claiming: the suite is 135 tests that run in
> about fourteen seconds with no display and no root, and CI runs `tbd bench --gate` on
> every push, failing the build at 64 MB RSS, 1% idle CPU or under 30 MB/s scan
> throughput. On a single-core container it prints 22 MB, 0.0% and 55 MB/s.
>
> What I want from this thread: people who run small servers telling me which of
> those five shields would have actually caught something they lived through,
> and which one is theatre. Issues with the files and acceptance criteria named
> are open for anyone who wants to write code.

## awesome-selfhosted

The list takes additions as a YAML issue against
`awesome-selfhosted/awesome-selfhosted-data`, using the "Add software" form.
Suggested values:

```yaml
name: "TBD"
website_url: "https://github.com/Mahm0udhazem/TBD"
source_code_url: "https://github.com/Mahm0udhazem/TBD"
description: "Endpoint defense for servers and workstations: ransomware canaries, process and connection heuristics, quarantine, firewall control and a brute-force guard, all local."
licenses:
  - GPL-3.0
platforms:
  - Python
tags:
  - Security
depends_3rdparty: false
icon_url: "https://raw.githubusercontent.com/Mahm0udhazem/TBD/main/assets/logo.png"
```

Three things to check in the form when you fill it in, because they change:

- **License identifier.** Copy the exact identifier from their `licenses.yml`.
  `GPL-3.0` may need to be written as `GPL-3.0-only` or `GPL-3.0-or-later`.
- **Tags and platforms.** Pick from their `tags/` and `platforms/` directories.
  There is no Docker image and no .deb yet, so `Python` is the only platform
  that applies today.
- **Description.** Under 250 characters, sentence case, no marketing words.

## Timing and rules

- **awesome-selfhosted is not ready yet.** Their checklist requires the project
  to have been first released more than four months ago, and the first commit
  here is 2026-11-05. That gate opens around March 2027. Submitting earlier
  gets the issue closed, which is worse than waiting.
- **r/selfhosted:** read the current rules before posting, and answer every
  comment for the first few hours. A post that is only a link gets removed;
  the body above is written to stand on its own.
- **Hacker News:** post the link, then the first comment immediately. Weekday
  mornings, US Eastern, is when there are people around. Do not ask for upvotes
  anywhere, ever.
- **One venue at a time**, a few days apart. If r/selfhosted finds a real
  problem, fix it before HN sees the same text.
- **Do not buy stars, accounts or commits.** GitHub flags the accounts behind
  them and sometimes the repository with them, and the people you actually want
  can tell. The thing that brings contributors is a scoped issue they can
  finish in an evening.
