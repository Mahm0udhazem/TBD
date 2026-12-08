# TBD roadmap

## Where it is now (2.1.0)

Two ways to run the same engines: the desktop interface, and a headless mode
that starts in a fraction of a second and fits on a small VPS. Firewall control,
a brute-force guard, a read-only phone panel, optional Telegram alerts,
WireGuard tunnel control and a blocklist cache are in.

Detection is still userland polling. That is the honest ceiling of this design
and the first item below is about lifting it.

## Next

### Event sources instead of polling
- Windows: ETW for process, file and network events.
- Linux: auditd or eBPF for process lineage and file writes; fanotify for the
  live guard.
- macOS: Endpoint Security framework.
- Keep the polling engines as the fallback for hosts where those are not
  available.

### Detection quality
- Rules as data files mapped to MITRE ATT&CK techniques, so they can be
  reviewed and extended without touching code.
- File-type-aware entropy baselines instead of one global threshold.
- A process-lineage graph rather than pairwise parent checks.
- Quarantine keys in the OS keychain instead of a file next to the vault.

### Distribution
- Code signing for the Windows installer and the macOS bundle.
- An auto-updater that verifies a signature before applying.
- A software bill of materials with each release.
- Windows ARM64 build job.

### Platform gaps worth closing
- Windows: read security event 4625 so the brute-force guard works there too.
- macOS: write the pf anchor reference into `/etc/pf.conf` with consent, so the
  rules survive a reboot without a manual step.
- Linux: `ip6tables` alongside the IPv4 chains.

### Mobile
Android and iOS need their own applications built on the platform APIs. A
PySide6 desktop build cannot become either one. This stays separate work, and
anyone promising a phone build from this codebase is promising something that
does not exist.
