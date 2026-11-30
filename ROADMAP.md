# TBD roadmap

## Current state

The desktop application runs on Windows, Linux, and macOS. The interface is
built with PySide6 and QML, so the same layout reflows from a small window to a
large monitor. Detection and response engines remain in Python.

## Next steps

### v2.0 - native telemetry and a real detection engine
- Replace polling with operating-system events: ETW on Windows, fanotify and
  eBPF on Linux, and Endpoint Security on macOS.
- Move detection rules out of the source into data files, each mapped to a
  MITRE ATT&CK technique.
- Add a process-lineage graph and file-type-aware entropy baselines.
- Encrypt the quarantine with AES-GCM and store keys in the OS keychain.
- Add per-process network containment instead of a full host air-gap.

### Platform expansion
- Windows ARM64: add an ARM64 build job and matching installer.
- Android: a separate application using the same concepts but native Android
  APIs, distributed as an APK. First launch shows the full settings wizard.
- iOS: a separate Swift application using iOS background execution and network
  extension APIs, distributed as an IPA/test build. First launch shows the
  same settings wizard.
- Mobile platforms cannot run the Python engine or the desktop interface, so
  they need their own implementations rather than a packed Python binary.

### Quality and distribution
- Restore an automated test suite in CI.
- Sign releases and add an auto-updater.
- Publish a software bill of materials with each release.
- Complete Arabic localization and keyboard accessibility.
