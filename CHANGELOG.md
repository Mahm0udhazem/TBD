# Changelog

All notable changes to this project are documented in this file.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added
- The static model score has a control in the interface: Settings, Detection,
  "Static model score", with one sentence saying what it does and what it
  needs, and its measured numbers underneath. It is off on a new install,
  because it has never run against a real machine's files.

### Changed
- The first-run screen no longer lists the static model score among what a new
  install gets, because it is off by default. It says so, and calls it a second
  opinion rather than a detector.

### Fixed
- The static model score needs numpy, not numpy and LIEF: LIEF is used when it
  is present and skipped when it is not, and both paths gave the same score on a
  57 MB installer. The settings sentence said otherwise.
- "Without them the setting does nothing and says why" was a promise nothing
  kept: `unavailable_reason()` was only read by tests, and a missing numpy
  produced a silent None from every score. `tbd scan` now prints the reason
  instead of a "scored 0 of N" line that reads as a clean result, and the
  settings row shows it in place of the measured numbers.
- The status badge no longer says "Protected" on an install that only reports.
  With auto-kill off it reads "Watching", the panel and the phone app say
  "Watching (detection only)", and "Protected" is used only when a confirmed
  hit is actually quarantined and its process ended.
- Two more lines described behaviour the code does not have: the live file
  guard claimed it quarantines a match, and the overview counted "Threats
  blocked" when nothing is blocked by default. Both now say what happens.
- Two settings lines described behaviour the code does not have. "Terminate
  detected threats" claimed that off still quarantines, and the real-time folder
  guard claimed it quarantines a match; with auto-kill off nothing is
  quarantined and nothing is ended. Both lines now say what happens and which
  switch decides it.

### Changed
- `use_ml_model` now defaults to off. It was on, which contradicted the
  documentation and switched on a classifier that needs optional dependencies
  for people who never asked for it.

## [2.3.2] - 2026-12-09

### Added
- `scripts/install.sh`: one line installs TBD on Linux into `~/.local`, with no
  root, no package manager and no Python. It downloads the AppImage, writes a
  `tbd` wrapper that falls back to unpack-and-run when the machine has no FUSE,
  and prints the version it installed. macOS gets the same command: it
  downloads the dmg, checks the UDIF trailer, mounts it and copies `TBD.app`
  into `~/Applications`. Windows is pointed at the installer.
- Definitions actually arrive. `core/signature_engine.py` now reads the bundle
  `tbd update apply` installed, so an applied bundle is the one the scanner
  matches against; before this, `load_signatures()` read only the seed file
  shipped in the repository and an installed bundle was invisible to every scan.
  A test installs a bundle containing one file's SHA-256 and asserts that file
  is flagged.
- The release key exists and its public half is pinned in
  `core/definitions.py`, so a stock install verifies definitions without setting
  anything. `tbd update apply` with no argument and no `--url` now downloads the
  rolling bundle from the release asset the daily workflow replaces.
- `.github/workflows/defs.yml` builds, signs and publishes that bundle daily:
  MalwareBazaar hashes, the feed cache as network IOCs, and the repository's
  pattern and rule files. It fails loudly when the signing key or the feed key
  is missing, because an unsigned bundle is refused by every install.

- Definitions keep themselves current. A `DefinitionsUpdater` runs with the
  engines in both `tbd run` and the window: it downloads the rolling bundle
  every six hours (first attempt after 90 seconds), verifies the signature,
  installs a newer one and records the outcome. A machine with no network keeps
  the bundle it already has and the failure is recorded rather than raised.
- The daily bundle accumulates instead of replacing. Yesterday's hashes are
  carried forward, so a short feed page can no longer make a machine less
  protected after an update than before it: entries leave only when they are
  older than 30 days, and a 50,000-hash cap (about 3.3 MB) evicts the oldest
  first so the download cannot grow without bound.
- The daily bundle now fetches the blocklist before it builds, so a fresh CI
  checkout is not silently empty of network indicators. When the blocklist
  yields nothing, the bundle's signed manifest carries the reason and `tbd scan`
  prints it beside the zero, so an empty IOC list never reads as "nothing was
  known today".
- The first signed bundle is published and a clean install picks it up with no
  configuration: bundle `2026.12.09` carries MalwareBazaar hashes, the abuse.ch
  blocklist, and the repository's patterns and rules, where the seed set it
  replaces had 1 hash and 5 rules. A bundle whose payload does not match its
  manifest is refused before anything is unpacked.
- Everything that reports on a scan now says which set it used: `tbd scan`
  prints the bundle version and its age, or says plainly that it is on the
  built-in seed set with nothing downloaded yet; `tbd update status` has an
  "in use" line; `tbd doctor` has a definitions check that warns when nothing
  has been downloaded or the bundle is more than three days old.

### Fixed
- `scripts/make_defs_bundle.py` called the Ed25519 signing method on the class
  instead of on the key, which returns None on this cryptography version. Every
  bundle it built crashed before being written, so no bundle had ever been
  produced by it.

### Changed
- A fresh install is protected without anyone opening Settings. The rule engine,
  its bundled signature set, the real-time guard over Desktop, Documents,
  Downloads and Pictures, brute-force protection, feed sync and the static model
  score are all on out of the box. The model score is context: it cannot change a
  verdict and cannot quarantine.
- Two switches stay off on purpose. `auto_kill` still never ends a process, and
  `per_process_firewall` now defaults to off: it could write a firewall rule for
  an executable the network sentinel flagged on a heuristic, and on a legitimate
  updater that silently cuts an app off the network. The alert still fires; the
  block is one switch away. The VPN kill switch and the public-IP check stay off
  too, because with no profile armed the first cuts all traffic and the second
  contacts a server.
- The onboarding screen now states what is on by default, in both languages.

### Fixed
- `tbd scan` no longer reports full coverage of files it refused to open. The
  refusals were always correct, but the walk dropped symlinks and special files
  before the scanner saw them and the summary said "Scanned 40 file(s), 0
  flagged" while six files were never looked at. Refusals are now classified
  with `lstat` and the `S_IS*` tests, so nothing is followed or opened, and
  reported two ways: one stderr line with the counts per reason, and a `skipped`
  array in `--json` with the reason for each path. Paths are recorded as typed,
  so the array diffs cleanly across machines, a directory passed as the root is
  not counted as a refusal, and the exit code is unchanged. Reported by
  @hamids-ai-automations in #2.

### Changed
- A release note now opens with the platforms that release actually carries,
  generated from the artifacts that were built, so a missing dmg reads as a
  missing dmg instead of an omission. The notes themselves live in
  `docs/release-notes.md` and change with the code, instead of being pasted into
  the workflow and left to drift.
- macOS is built on tags only and stays best effort: a job that never gets a
  runner is a warning in the log, not a red release, and it is not re-run by
  hand.
- The Windows smoke test measures how long a child process lived between two
  observations of it, so a process that starts late in the watch window can no
  longer be reported as long-lived. It fails above 25 s, which is a host read
  that never came back.

## [2.2.1] - 2026-12-08

### Fixed
- No external command shows a window any more. The brute-force guard read the
  Windows security log by starting `wevtutil`, and a child process started
  without `CREATE_NO_WINDOW` gets a console of its own: a `wevtutil.exe` window
  opened in front of the app every five seconds. Every command now goes through
  `core/spawn.py`, which sets `CREATE_NO_WINDOW` and `STARTF_USESHOWWINDOW` with
  `SW_HIDE`, and a test fails if any module starts a process outside it. The one
  exception is the elevation prompt, which is supposed to ask.
- The guard polls at a cadence that matches what a poll costs: every 2 s for a
  log file it can `read()`, every 15 s where a poll is a `journalctl` process,
  and every 30 s for `wevtutil`, which loads .NET before it answers. It was
  every 5 s everywhere, which on Windows was a process spawn every five seconds
  for as long as the app ran. Five failures inside ten minutes is still caught
  at the slower cadence, because that is the window the threshold is measured
  over. `tbd status` and the interface report the real interval instead of
  implying one.


## [2.2.0] - 2026-12-08

The first release a Windows user can actually run. Everything below 2.1.1 was
written for a server and never checked on a desktop.

### Added
- A phone companion: `tbd mobile` serves an installable app (PWA, the same
  code on Android and iOS) with host status, alerts while it is open, and two
  actions, blocking an address and lifting a ban. It is off by default.
  - Nothing behind it is readable without a paired device. Pairing is a six
    digit code printed on the host, valid for ten minutes, single use, and
    burned after five wrong guesses, rate limited per address. The device
    token is kept as an `HttpOnly`, `SameSite=Strict` cookie and only its
    SHA-256 hash reaches disk.
  - Remote access through a tunnel is a second switch. A request carrying
    forwarded headers is answered with the same 404 as an unknown path unless
    `mobile.remote_enabled` is set and the request arrived over https, so a
    leaked tunnel address reads nothing.
  - A `POST` needs the app's own header and a matching `Origin`, so a page on
    another site cannot make a paired phone block an address.
  - The two actions need a firewall backend and root, the same as the CLI, and
    the screen says so when they are unavailable. Nothing else can be changed
    from the phone.
  - There is no background push: a closed phone is reached by the Telegram
    path that already exists, and the app says so instead of implying more.
  - `tbd run` starts the app when `mobile.enabled` is set, so the phone shows
    the same state and the same log lines as the console.
  - The app is the whole panel, not a status page. Overview, Network, Quarantine,
    Scan, Processes, Feeds, Definitions, Canary, Doctor, Log, Phones, Service
    unit and Settings are all there, and every action the CLI can take on the
    host can be taken from the phone through the same core objects: firewall
    rules and the filtering switch, program blocks, quarantine restore and
    delete, ending a process, feed sync, update check/install/rollback, canary
    plant and clean, a scan and a bench, VPN up and down, network isolation,
    revoking a phone, the settings whitelist, and a Telegram test. Every write
    is logged on the host with the phone's label.
  - A capability the host does not have is refused with `409` and the host's
    own reason, and the screen shows that reason instead of a control that does
    nothing. Isolation is not offered through a tunnel, and the screen says why.
  - Settings from the phone are a fixed whitelist with type and range checks.
    The Telegram token and the feeds Auth-Key can be set and are never sent
    back; the app reports only whether they are set.
  - The app's Overview screen states how it is exposed: the address and port it
    bound to, whether that is every device on the network or this host only, and
    whether remote access is on. Pairing attempts, refused tunnel requests and
    hits on unpaired routes are written to the host log, once per source per
    window rather than once per poll.

- A VPN client, not a VPN service: `tbd vpn` imports a WireGuard `.conf` or an
  OpenVPN `.ovpn`, connects and disconnects from the console, the desktop
  Network page and the phone app, and reports what the driver actually said.
  - OpenVPN is a supervised child process, not a shell wrapper: TBD starts it
    with a log and a pid file, reads the log until the tunnel is up, fails on
    the line that failed, gives up after 25 seconds and stops the process. A
    stopped process is waited for, so a dead tunnel is never reported as up.
  - Profiles are copied into a folder only the owner can read, with the files
    they reference. A profile that needs a username and password stores them in
    a `0600` file through `tbd vpn credentials`, never in `settings.json`.
  - A kill switch built from the firewall TBD already controls: one `iptables`
    chain on Linux, one pf anchor on macOS, and on Windows the outbound default
    plus a `TBD Kill Switch` rule group. It allows the tunnel, loopback, the
    server address and DHCP, drops the rest, refuses to arm with no tunnel up,
    records the previous Windows outbound policy before changing it, verifies
    what it applied, and rolls back a failed arming.
  - The phone gets the same tunnels behind the paired-device cookie, with the
    same cross-site refusal as every other phone route.
- The desktop app holds a single-instance lock: a second copy exits with a
  message instead of starting a second set of shields on the same host and
  racing the first one on the settings file.
- `TBD --version-file PATH` writes the version the binary itself carries. A
  windowed build has no console, so this is how a build or a support script
  asks the installed app what it is instead of trusting the tree it came from.
- `tbd doctor --bundle PATH` writes a support bundle with the diagnostics, the
  platform, the log tail and the feed status, with every token, password and
  key replaced by `[removed]` before it is written, so it is safe to send.

### Changed
- Detection only is the default everywhere. `tbd run` reports a hit and does
  not kill or quarantine anything unless `--autokill` is passed, and the
  startup banner says which mode is running. A heuristic false positive that
  ends a production process on a server is worse than the threat it guessed at.
  The Settings switch still opts in for the desktop app.

Phase 0 of the capability plan: the ways the tool could mislead or hurt its host.

### Fixed
- The Network page and the process list no longer freeze the window. The
  firewall state was read with two PowerShell calls on the interface thread
  every five seconds, and the process list asked for it once per row: 48% of
  wall clock blocked, worst tick 3.11 s, the Processes page frozen for 3.02 s.
  The read now happens in the background and the worst tick is 102 ms, still
  102 ms with a deliberately slowed 2.5 s cold PowerShell.
- `is_private("")` returned `True`, so an empty address counted as local. The
  helper now fails closed on an empty, missing or unparseable address, and the
  private ranges are listed explicitly instead of taken from
  `ipaddress.is_private`, which counts documentation ranges such as
  `203.0.113.0/24` and `2001:db8::/32` as private.
- The AppImage is built on Ubuntu 22.04 instead of 24.04. It used to require
  glibc 2.38 and exit with a `GLIBC_2.38 not found` error on Ubuntu 22.04 and
  Debian 12, which is what most people run. The shields used to be started
  before the first frame was drawn, and on Windows that meant reading
  the registry, the scheduled-task store and the per-process IO
  counters with nothing on screen. They now start behind the window,
  so the interface answers at once and a shield that fails shows up as
  a line in Activity instead of a dead window.
- `tbd feed sync` reports a failing source as a failure. It used to print
  "Cached 5 entries from 1 source(s)" and exit 0 while URLhaus, MalwareBazaar and
  ThreatFox answered HTTP 410 for want of an abuse.ch Auth-Key. The Auth-Key is
  now sent when `TBD_ABUSE_KEY` or `feeds.auth_key` is set, a 410 is named in the
  message, and a sync that would shrink the cache by half is refused so a broken
  source cannot empty the blocklist.
- The live file guard no longer sweeps every file once a second. It uses the
  native watcher, then `watchdog` (inotify, ReadDirectoryChangesW, FSEvents) when
  installed, and only then a polling fallback, now every 30 seconds instead of
  every second, with a bounded event queue and a capped tracking table. The old
  sweep measured about 16% of one core on 20,000 files.
- `tbd scan` walks the tree lazily with `os.scandir` instead of building the
  whole file list first, honours `--limit` while walking, and takes `--exclude`.
- `signature_engine.check_file` caps its read at 32 MB, streams the hash of
  larger files, and says when pattern matching only saw the first slice.
- Quarantine calls the fixed-XOR fallback what it is: `protection:
  obfuscated-xor`, not encryption. Only the native AES-GCM path is encryption.
  The vault key file is written 0600.
- The scanner counts bytes with `Counter` and samples entropy above 2 MB, and
  matches all signature strings in one pass. Measured here: 13 MB/s before,
  53 MB/s after, on the pure-Python path.
- `tbd bench` reports RSS, idle CPU, scan throughput and per-file inspection
  time, with `--gate` for CI. The build now runs it on every change and fails
  when RSS goes over 64 MB, idle CPU over 1%, or scan under 30 MB/s.

## [2.1.1] - 2026-12-08

The review pass over 2.1.0, and the version the application reports.

### Fixed
- The scanner caps how much of a file it reads, refuses symbolic links and
  non-regular files, and never presents a hash of a sample as the hash of the
  whole file.
- Quarantine restore verifies the recovered bytes against the SHA-256 recorded
  when the file was taken, stages the write and swaps it in, and keeps a corrupt
  index instead of replacing it with an empty one.
- System commands give up after 15 seconds instead of hanging a shield.
- The firewall command history is capped, so a long-running service does not
  accumulate every command it ever issued.
- The phone panel answers with an error page when host state cannot be read,
  instead of dropping the connection.

## [2.1.0] - 2026-12-08

Server release. TBD now runs headless, controls the host firewall, and defends
the login path as well as the file path.

### Added
- `core/firewall.py`: firewall control with three backends - PowerShell
  NetSecurity on Windows, iptables chains `TBD-IN`/`TBD-OUT` on Linux, and a
  `tbd` pf anchor on macOS. TBD lists, adds and deletes only the rules it
  created, reports which capabilities each backend really has, and can print
  the exact command without running it.
- Headless mode: `TBD.py status|run|scan|firewall|ban|quarantine|canary|feed|vpn|panel|service`
  with no Qt import, plus `packaging/tbd.service`.
- `core/intrusion.py`: brute-force guard that reads the authentication log,
  counts failures per address in a sliding window, and bans through the
  firewall. Bans expire, and loopback and private ranges are never banned.
- `core/engines.py`: one place that builds and runs the shields, shared by the
  desktop bridge and the CLI, so a setting means the same thing in both.
- `core/telegram.py`: optional alert delivery, off by default, queued and rate
  limited so a slow API cannot stall a shield.
- `core/wireguard.py`: start and stop tunnel configurations that already exist
  in `/etc/wireguard`. No key management, no server role.
- `core/feeds.py`: blocklist download with a validated, atomic local cache, so
  matching keeps working with no network.
- `core/panel.py`: read-only local web panel for a phone on the same network,
  off by default, token in the path, no action endpoints.
- `core/status.py`: one description of host state, shared by the CLI, the panel
  and the interface.
- `TBD.py doctor`: one command that checks the Python version, firewall
  backend, privileges, existing TBD rules, the auth log the guard reads, the
  quarantine vault, the settings schema, the panel port, free disk space, the
  WireGuard binary and Telegram. Exit code 1 when something blocking fails, so
  a provisioning script can gate on it.
- Windows brute-force support: `core/intrusion.py` reads Security event 4625
  through `wevtutil`, skips events it has already counted, and reports a
  missing elevation instead of failing quietly.
- The panel refuses any client that is not on a private address, compares its
  token in constant time, and sends `no-store` and `no-referrer` headers so the
  token in the path cannot leak through a referrer.
- `core/rotating_log.py`: `tbd run --log FILE` rotates at 5 MB and keeps three
  copies, so a long-running service cannot fill the disk with its own log.
- The brute-force guard recognises IPv6 private ranges (loopback, link-local,
  unique-local and IPv4-mapped addresses) and says plainly that it cannot ban a
  public IPv6 address yet, instead of handing an IPv6 string to an IPv4 rule
  builder.
- `tbd run` reports at startup when the host has no firewall backend, so the
  service never looks protected while bans and blocking are off.
- `tests/`: 60 pytest tests covering the firewall command builders, settings
  migration, the brute-force parser, the scanner, the blocklist cache, the panel
  token check, the Windows event parser, the panel address guard, the doctor
  command and the CLI.
- `docs/CLI.md`, `docs/FIREWALL.md`, `scripts/capture_previews.py`.

### Changed
- The interface is rebuilt: new shell with grouped navigation, working dark and
  light themes, a Network page (firewall, bans, tunnels), a process table with
  per-program blocking, structured scan results, confirmations before anything
  destructive, and controls that follow the app palette instead of the system
  one.
- Arabic and English text rewritten as plain manual prose. Every key exists in
  both languages, and a test fails if one does not.
- Settings schema 2, with migration from the old theme names and nested
  defaults. Writes are atomic.
- The theme setting now actually changes the theme. It was saved and ignored.
- README rewritten around the server case, with an explicit "what this is not".

### Fixed
- `pefile` is imported lazily, so a machine without it no longer fails at
  import; non-PE heuristics still run.
- The ransomware shield refreshed every process's IO counters every 0.5 s. It
  now refreshes every 2 s, which is the same attribution quality for a fraction
  of the cost.
- The process table called `exe()` and `cmdline()` on every PID every 4 s. It
  now scores by name and only pays for those calls on the names that can score.
- The live file guard reads a changed file once instead of twice, and only scans
  extensions that can execute.
- The network sentinel polls TCP only, at a configurable interval.

- The scanner no longer reads an unbounded file into memory: anything above
  64 MB is sampled, the result says `sampled: true`, and a hash of the sample is
  reported instead of a hash that looks like it covers the whole file. Symbolic
  links and anything that is not a regular file are refused, so a scan cannot be
  walked into `/dev/zero` or outside the folder it was given.
- Quarantine restore verifies the recovered bytes against the SHA-256 recorded
  when the file was taken, refuses to write a damaged copy, and swaps the file
  into place instead of writing over the target. The index is written
  atomically, and a corrupt index is kept beside the vault rather than being
  silently replaced with an empty one, which used to lose every entry.
- System commands run with a 15 second timeout, so a wedged `ip` or `netsh` can
  no longer hang a shield or a button in the interface.
- The firewall command history is capped, so a service running for weeks does
  not accumulate every command it ever issued.
- The panel answers with an error page when host state cannot be read, instead
  of dropping the connection with a traceback.

## [2.0.0] - 2026-11-30

### Changed
- Replaced the CustomTkinter dashboard with a PySide6/QML interface that
  reflows for any window size and supports full RTL layout.
- Added a first-run settings wizard used on every platform.
- The Python engines now talk to the interface through a Qt bridge instead of
  direct widget calls.

### Added
- Optional Rust native core (`native/`) with fast Shannon entropy, windowed
  entropy peaks, static PE analysis, and native behavioral scoring.
- AES-GCM authenticated quarantine when the native core is available, with
  fallback to the old XOR mask for legacy entries.
- Offline signature engine, Live File Guard, and optional per-process outbound
  blocking.

## [1.0.1] - 2026-11-30

### Fixed
- Ransomware shield respects `auto_kill`; quarantine writes its manifest before
  removing the original file; settings changes reach the running engines.

## [1.0.0] - 2026-11-30

### Added
- Initial open-source release: behavioral sentinel, canary traps, heuristic PE
  scanner, outbound watchdog, persistence guard, quarantine vault, air-gap
  switch, English and Arabic interface.
