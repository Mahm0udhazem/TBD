# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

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
