A fix for something 2.2.0 got wrong on Windows, plus one thing it wasted.

- No external command shows a window any more. The brute-force guard read the
  Windows security log by starting `wevtutil`, and a child started without
  `CREATE_NO_WINDOW` gets a console of its own, so a `wevtutil.exe` window
  opened in front of the app every five seconds. Every command now goes through
  one helper that sets `CREATE_NO_WINDOW` and `STARTF_USESHOWWINDOW` with
  `SW_HIDE`, and a test fails if any module starts a process outside it. The
  elevation prompt is the one exception, because it is supposed to ask.
- The guard polls at a cadence that matches what a poll costs: 2 s for a log
  file it can read, 15 s where a poll is a `journalctl` process, 30 s for
  `wevtutil`. It was 5 s everywhere, which on Windows meant a process spawn
  every five seconds for as long as the app ran.

Windows CI installs this build, launches it, and fails if any child of the app
owns a visible window, if more than ten child processes start in a minute of
sitting still, or if the app stops answering.

Limits that still hold: the tray icon is not in this release, IPv6 addresses are
reported but not banned, and the Windows and macOS firewall backends are covered
by tests on their generated commands only.
