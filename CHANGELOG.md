# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [2.0.0] - 2026-11-30

### Changed
- Replaced the CustomTkinter dashboard with a PySide6/QML interface that
  reflows for any window size and supports full RTL layout.
- Added a first-run settings wizard used on every platform.
- The Python engines now talk to the interface through a Qt bridge instead of
  direct widget calls.

### Added
- Optional Rust native core (`native/`) with fast Shannon entropy, windowed
  entropy peaks, static PE analysis, and native behavioral scoring. Python uses
  it when installed and falls back to the pure-Python implementation otherwise.
- AES-GCM authenticated quarantine when the native core is available, with
  automatic fallback to the old XOR mask for legacy entries.
- New vector logo in `assets/logo.svg` and `assets/logo.png`.
- Release publishing now requires an explicit `publish` input in CI, so builds
  can be produced without publishing them.
- Offline signature engine with a local JSON database, a fast Rust directory
  scanner, and a "Quick offline scan" button in the Scanner page.
- Behavioral scoring now checks the process chain up to four ancestors, not
  just the direct parent.
- Live File Guard: offline real-time folder monitoring through the native
  watcher, with automatic quarantine of detected threats and a polling fallback.
- Local YARA-style rules (`assets/rules.yar`) evaluated in Rust, combined with
  the hash/pattern signature database.
- Optional per-process outbound firewall blocking for suspicious network
  connections, controlled from Settings.

## [1.0.1] - 2026-11-30

### Fixed
- Ransomware shield now respects the `auto_kill` setting.
- Quarantine writes its manifest before removing the original file, with
  rollback on failure.
- Settings reset reapplies every engine and widget, including canary locations.
- The sensitivity setting is applied to the file scanner.
- Canary folder checkboxes now change where decoys are planted.
- Autostart failures are reported instead of being hidden.
- High-entropy non-PE files now add to the risk score.
- Behavioral rules no longer stop when a single process property is denied.
- Alerts reach the UI through a queue, and the threat counter is updated on the
  main thread.
- Tab relabeling tolerates changes in customtkinter internals.
- Corrected the English process counter label.

### Changed
- Startup asks the operating system for elevated privileges through its normal
  prompt (UAC, pkexec), with a graceful fallback when it is declined.
- Windows-only modules now import safely on Linux and macOS, with platform
  specific autostart and network controls.
- Release builds are produced for Windows, Linux (AppImage), and macOS (dmg).

## [1.0.0] - 2026-11-30

### Added
- Initial open-source release of the TBD endpoint defense engine.
- Behavioral process and LOLBin sentinel.
- Ransomware canary traps with Shannon-entropy monitoring.
- Heuristic PE and string scanner.
- Outbound C2 / reverse-shell watchdog.
- Registry and startup persistence guard.
- XOR-mask quarantine vault with lossless restore.
- Network air-gap kill-switch and one-click restore.
- CustomTkinter dark-theme dashboard with English/Arabic (RTL) i18n.
- GPL-3.0 licensing and contribution guidelines.

### Changed
- Safer ransomware process attribution using write-byte deltas and a
  system-critical process skip list.
- Honest terminology for the quarantine vault (XOR obfuscation, not encryption).
