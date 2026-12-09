# Audit of TBD, December 2026

This is the working record of a full pass over the repository after v2.3.1 went
out. It says what was wrong, what has been fixed and where, and what is still
open. Every line with a file and a line number was read in the tree, not guessed.

## 1. Fixed in this pass

**The version lived in more than one place.** Two copies had drifted apart and
neither complained:

* `core/version.py` said 2.2.1 when the v2.3.0 tag said 2.3.0. The Windows build
  compares the two and failed the job, which is why v2.3.0 went out with no
  installers.
* `installer/tbd_installer.iss` had its own `MyAppVersion "2.0.0"`, months out
  of date. Windows showed 2.0.0 in Apps & features while the app showed 2.3.1.
  Nothing checked that number at all.

The version now comes from `core/version.py` and nowhere else. The installer
refuses to build without it, the build passes it in, and the Windows smoke test
reads `DisplayVersion` back out of the registry, which is the copy that went
stale unnoticed. `tests/test_installer_version.py` fails if a second copy
appears.

**The release job could never have published.** It downloaded the three
installers and then built the release text from `docs/release-notes.md`, without
ever checking the repository out, so the file was not there. Every release
attempt would have died at that step. It now checks out first.

**macOS was invisible to a dry run.** The macOS job only ran when the ref was a
tag, so a manual run could never show whether the dmg still built. It was the
one platform nobody could check before a release. It now runs on both triggers.

**The model tests never ran in CI.** The test job installed psutil, pefile,
pytest and cryptography, but not numpy or lief, and the model tests use
`importorskip`. The suite reported green while the whole static-model path,
which ships on by default, was skipped. Both are installed now.

**No QML was ever parsed.** Pages are lazy loaders, so a broken page opens the
window normally and fails only when someone clicks it. The Windows job now runs
`pyside6-qmllint ui/qml/*.qml` before packaging. On this tree it reports 0
errors and 548 warnings, so the step gates syntax errors today; see section 3
for the warnings.

**Three places in the window failed silently**, and all three now say what
happened: a blocked-program lookup that failed left blocked programs looking
ordinary, a process pass that stopped early showed a short list that looked like
a quiet machine, and a stats tick that failed froze the CPU, memory and disk
numbers at their last good values. Each logs, and the process table tells the
person its list is incomplete.

**Three real bugs from the mobile work**, merged after the release:
`is_private` failed open on an empty or unparseable address; `toast` is a Qt
signal and was called as a method in 22 places, so every action in the window
raised a TypeError after doing its work and no message appeared; and the
installed Windows build had no way to pair a phone at all.

## 2. Found, still open

**Silent failures.** The same class as the toast bug: the work fails and the
window looks like it worked.

| Where | What happens now | Live or latent |
| --- | --- | --- |
| `ui/app.py:1099` | A failed desktop notification falls through to `print(..., file=sys.stderr)`. The Windows build is PyInstaller `noconsole`, so that text goes nowhere. | latent |
| `core/killswitch.py:83` | The DNS fallback for a tunnel endpoint swallows every error and returns an empty list. The kill switch then records `endpoints: []` with no reason given, and what that means for the armed rules depends on `plan()`. | latent |

**QML warnings.** `pyside6-qmllint` reports 548 warnings and 0 errors:
501 `unqualified` (the `bridge` context property, expected in this style), 27
`missing-property`, 18 `incompatible-type` (a `QColor` bound to a string
property, mostly `accent: Theme.accent`), 5 `index`, 3 unused imports, 1
`import` warning on `Theme.qml` (the `qmldir` does declare `singleton Theme`, so
that one is the tool not seeing the import path), 1 block-scope variable
declaration.

Two of those groups were read rather than assumed:

* The 18 `incompatible-type` warnings are `accent: Theme.accent`, where the
  component declares `property string accent` and uses the empty string as
  "no accent" (`visible: card.accent !== ""`) and then `color: card.accent`.
  QML converts the colour to a string and back, so it renders correctly. The
  string is a deliberate sentinel, not a mistake. Left alone.
* The 27 `missing-property` warnings are all lookups through `parent`, such as
  `text: parent.parent.parent.title` in `SettingsPage.qml:44` and
  `text: parent.text` in `main.qml:113`. They work today, but they break
  silently if one wrapper is added to the tree: the text simply disappears.
  They should become named ids. That needs the pages rendered and looked at, so
  it is the next piece of work, not a blind edit.

The lint step gates errors and not warnings for now.

**Stale docs.** `ROADMAP.md` still opens with "Where it is now (2.1.1)".

## 3. Inventory

Top level, and what each part is for:

* `core/` — the engine: scanning, signatures, firewall, VPN and kill switch,
  intrusion detection, quarantine, the mobile server, the CLI, the optional
  static model under `core/ml/`. 41 modules, all reachable.
* `ui/` — the Qt Quick window: `app.py` (the bridge) and `ui/qml/` (22 QML
  files, one per page plus shared components).
* `native/` — a small Rust crate built with maturin and imported as `tbd_core`.
* `signatures/` — 1041 tracked rule files. Largest directory by far.
* `installer/` — the Inno Setup script and the Qt pruning helper.
* `packaging/` — one systemd unit.
* `scripts/` — three development tools: preview screenshots, feed checks, and
  the definitions bundle builder. Not imported by the app, run by hand.
* `tests/` — 18 files, 356 tests.
* `docs/`, `preview/`, `assets/`, `history/` (kept empty on purpose, see
  `.gitignore`), `.github/workflows/` (the build and release pipeline with its
  six jobs, plus separate workflows for the feed refresh and the daily
  definitions bundle; the site is deployed from a gh-pages branch by GitHub
  Pages).

Module-level scan: every module under `core/`, `ui/` and `installer/` is
imported by something. There is no orphaned module. The only unreferenced files
are the three scripts, which are development tools by design.

**Duplicated helpers.** Two functions have byte-identical bodies in two
modules: `_exe` in `ui/app.py:1071` and `core/mobile_actions.py:173`, and the
silent `log_message` override in `core/panel.py:78` and `core/mobile.py:659`.
Both are four lines or fewer and both copies currently agree. Left as they are:
merging them means touching two HTTP servers and the window for no behaviour
change, and the copies are small enough to read at a glance. Worth knowing they
exist if one of them ever grows a fix the other does not get.

## 4. Checked and clean

* Nothing generated is tracked: no `__pycache__`, no `dist/`, no wheels, no
  logs, no local databases. `.gitignore` covers them.
* No bare `except:` anywhere. Every handler names a type.
* The phone server is off by default, and remote access is a second switch that
  is also off. It binds `0.0.0.0` only once the user starts it, and then it
  requires a paired device token; pairing codes are single use and rate limited.
* The VPN kill switch is off unless armed, and it refuses to arm without a
  tunnel interface name rather than guessing.
* The public-address check is opt-in and does nothing until a URL is set.
* No credentials in the tree.
* Every test asserts something. The two functions a scan flagged as
  assertion-free are a nested helper inside a fake class and a test that raises
  `AssertionError` itself.
* Nothing in the tree needs newer than Python 3.9 syntax, so the README's 3.9
  badge is not a lie. CI runs 3.10 and 3.12.
* The feed list is empty by default and there is no key, so the feeds being
  "on" makes no network request until someone configures a source. The README's
  "no cloud" claim still holds as written.

## 5. Numbers

* Suite: 374 passed, 0 failed, 0 skipped, about 72 seconds, on both Python
  3.10 and 3.12 in CI. The exact count moves as work lands; the point is
  that nothing skips.
* Build: all three platforms, on the head this document was committed with.
