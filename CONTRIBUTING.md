# Contributing

Thanks for looking. TBD is GPL-3.0, it is a security tool, and it runs with
elevated rights on machines people care about. That shapes everything below.

## Ways to help

- **Report a bug.** Use the bug template. The `tbd doctor` output is worth more
  than a paragraph of description.
- **Suggest a feature.** Describe the case, not only the mechanism. "My VPS
  gets 400 failed SSH logins an hour from one /24" is a case. "Add a subnet ban
  option" is a mechanism that may not be the right one.
- **Write code.** Fork, branch, open a pull request. Small and focused beats
  large and clever.
- **Test on a platform we do not have.** macOS and Windows firewall backends are
  only checked by inspecting the commands they generate. Someone with a real
  host is worth a lot.
- **Fix the docs.** If a document says something the code does not do, that is a
  bug, and it is the kind we care most about.

## Set up

```bash
git clone https://github.com/Mahm0udhazem/TBD.git
cd TBD
python3 -m venv .venv
.venv/bin/pip install psutil pefile pytest
```

Headless commands need only `psutil`. `pefile` adds PE structure analysis. Qt
(`PySide6`) is needed only for the desktop interface:

```bash
.venv/bin/pip install -r requirements.txt
.venv/bin/python TBD.py
```

The Rust core in `native/` is optional. Everything works without it, slower and
with fewer checks, which is exactly how it is tested in CI:

```bash
.venv/bin/pip install maturin
.venv/bin/python -m maturin build --release --manifest-path native/Cargo.toml --out wheels
.venv/bin/pip install wheels/*.whl
```

`pip install watchdog` adds the event driven file watcher for installs without
the Rust core.

## Run the tests

```bash
.venv/bin/python -m pytest tests -q
```

The suite needs no display and no root, and finishes in about a second. If your
change touches a firewall backend, a command builder or the CLI, add a test that
asserts the generated command line or the printed output. That is how the
Windows and macOS paths are covered on Linux CI, and it is the only thing
between a typo and a broken rule on someone's server.

Before a pull request that changes cost, also run:

```bash
.venv/bin/python TBD.py bench --gate
```

CI runs the same command. RSS over 64 MB, idle CPU over 1%, or scan throughput
under 30 MB/s fails the build.

## House rules

- **Keep the engines free of interface code.** Anything the interface needs goes
  through `ui/app.py`; anything the CLI needs goes in `core/`. The headless mode
  must never import Qt.
- **Say when a feature cannot work.** If a platform cannot express a rule, say
  so in the interface and in the docs. A rule that silently does nothing is
  worse than a disabled button.
- **Firewall code touches only TBD rules**, identified by their `tbd:<id>`
  comment or `TBD-` name. Every new backend needs a test that asserts the
  generated command line.
- **Be honest about the heuristics.** Do not describe TBD as an antivirus
  engine, and do not put a claim in the README or the interface that the code
  does not support. Do not call the XOR fallback encryption: it is obfuscation,
  and only the native AES-GCM path is encryption.
- **New hard dependencies need a reason.** An optional dependency that the
  feature degrades without is fine and is the preferred shape. A new entry in
  `requirements.txt` has to earn its place.
- **Both languages must have every key.** `tests/test_text_and_guard.py` fails
  if an interface string exists in English but not in Arabic, or is empty.
- **No network in the shields.** The blocklist download is a manual or scheduled
  action. A shield that phones home on its own is a design change, not a patch.

## Good first issues

Issues labelled `good first issue` name the files, the acceptance criteria and
the test to add, so you can finish one without waiting for a reply. Claim one by
leaving a comment, and open the pull request when the tests pass. If you get
stuck, say where: a half-finished pull request with a question is easier to help
with than silence.

`help wanted` issues are bigger and usually need hardware we do not have
(a Mac, a Windows host, an IPv6 network).

## What a reviewable pull request looks like

- One change per pull request. A rename plus a fix plus a new feature is three
  pull requests.
- The tests you added, and the existing ones still passing.
- An entry under `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md) when the
  change is visible to a user.
- No reformatting of files you did not otherwise touch. It makes the diff
  unreviewable, and this is a codebase where review is the safety net.
- If the change affects behaviour on a platform you cannot test, say so in the
  description.

Commit subjects in this repository are short and imperative, prefixed with the
area when it helps: `firewall: accept the none backend override`,
`ci: run the build on version tags`, `docs: ...`. No need to be strict about it.

## Security reports

Do not open a public issue for a vulnerability. Use the Security tab of the
repository, as [SECURITY.md](.github/SECURITY.md) describes.

## License

By contributing, you agree that your work is licensed under GPL-3.0.
