<p align="center">
  <img src="assets/logo.svg" width="112" height="112" alt="TBD">
</p>

# TBD

**Offline endpoint defense for servers and workstations.** Ransomware canaries,
process and connection heuristics, a startup persistence guard, a quarantine
vault, and firewall control with a brute-force guard. Everything runs on the
host: no account, no cloud, no telemetry.

The same five shields run behind a desktop interface or as a headless service,
so a 512 MB VPS gets the same protection as a laptop without importing a line of
Qt.

[![build](https://github.com/Mahm0udhazem/TBD/actions/workflows/build.yml/badge.svg)](https://github.com/Mahm0udhazem/TBD/actions/workflows/build.yml)
[![release](https://img.shields.io/github/v/release/Mahm0udhazem/TBD)](https://github.com/Mahm0udhazem/TBD/releases)
[![license](https://img.shields.io/badge/license-GPL--3.0-blue)](LICENSE)
[![python](https://img.shields.io/badge/python-3.9%2B-blue)](https://github.com/Mahm0udhazem/TBD/blob/main/.github/workflows/build.yml)
[![platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey)](#firewall-backends)

## Try it

On Linux, one line installs the release build into `~/.local`, with no root, no
package manager and no Python:

```bash
curl -fsSL https://raw.githubusercontent.com/Mahm0udhazem/TBD/main/scripts/install.sh | sh
tbd doctor
```

The script downloads the AppImage into `~/.local/lib/tbd` and writes a small
`tbd` wrapper beside it, which runs through FUSE where the machine has it and
unpacks and runs where it does not. `TBD_PREFIX` puts it somewhere else. On
macOS the same command downloads the disk image, mounts it and copies `TBD.app`
into `~/Applications`; Windows uses the installer from the releases page.

Headless from source: one dependency, no Qt, no root.

```bash
git clone https://github.com/Mahm0udhazem/TBD.git
cd TBD
python3 -m venv .venv && .venv/bin/pip install psutil
.venv/bin/python TBD.py doctor
```

`doctor` says what this host can and cannot back, and exits `1` when something
would make protection impossible. On a stock Python 3.10 venv it answers in
about 65 ms.

Desktop:

```bash
pip install -r requirements.txt
python TBD.py
```

Optional: `pip install watchdog` makes the file guard event driven on installs
without the Rust core.

Prebuilt packages: `TBD_Setup.exe` and a portable folder for Windows,
`TBD-x86_64.AppImage` for Linux, `TBD.dmg` for macOS, from the
[releases page](https://github.com/Mahm0udhazem/TBD/releases).

![Overview](preview/overview_1400x880.png)

## What it does

| | |
|---|---|
| **Ransomware canaries** | A decoy file planted in each folder you enable. A change to its bytes, or its deletion, trips the trap. TBD then names the process that wrote the most since the last sample, and ends that process when auto-kill is on. |
| **Process behavior** | Scores every process on command-line flags and parent lineage, up to four ancestors: Office spawning a shell, `vssadmin delete shadows`, encoded PowerShell, script hosts running from temp. At 70/100 it acts. |
| **Outbound connections** | Flags established connections to known backdoor ports, and any external connection from a script host or shell. On Windows it can block that program's traffic as well. |
| **Startup persistence** | Reports new autostart entries: Run keys (HKCU and HKLM), the Startup folder, `~/.config/autostart`, LaunchAgents. |
| **File scanner** | Static analysis with no network: entropy, PE sections and import table, ransom-note strings, script flags, local SHA-256 hashes, ASCII patterns, YARA-style rules through the Rust core. Files over 64 MB are sampled and the result says so. Symbolic links are refused. |
| **Live file guard** | Reacts to a changed file of a type that can execute, scans it once, and quarantines a match when auto-kill is on. Uses OS change events where they exist, and a 30 second sweep where they do not. |
| **Quarantine vault** | Keeps the original path. Restore verifies the bytes against the SHA-256 recorded when the file was taken and swaps the file into place. AES-GCM when the Rust core is installed, fixed-XOR obfuscation when it is not. |
| **Signed definitions** | `tbd update install` checks an Ed25519 signature over a bundle before anything is unpacked, installs it atomically, and keeps the previous set for `tbd update rollback`. The release public key is pinned in the code, so a stock install verifies definitions without being configured, and a bundle that fails to verify is refused with the previous set left in place. |
| **Firewall control** | Rules you can list and delete: block a port, an address or (on Windows) a program. TBD only ever touches rules it created. |
| **Brute-force guard** | Reads the authentication log, bans an address after 5 failures in 10 minutes, expires the ban after 60. Never bans loopback, private or link-local addresses. |
| **Host isolation** | One action drops every network interface, another brings them back. |
| **WireGuard** | Starts and stops tunnel configurations that already exist on the host. |
| **Local web panel** | Read-only status page for a phone on the same network, token in the path, private addresses only. Off by default. |
| **Phone app** | The whole panel as an installable app (PWA, Android and iOS): every screen and every host action, behind a paired device. Alerts while it is open. Remote access through a tunnel needs https and its own switch. Off by default. See [docs/MOBILE.md](docs/MOBILE.md). |
| **Telegram alerts** | Optional, off by default, and the only feature that sends anything about this host off it. The blocklist sync is a download you start yourself. |

Detection only is the default. A hit is reported and nothing is killed or quarantined unless you ask for it, with `--autokill` on `tbd run` or the switch in the desktop app. One heuristic false positive that ends a production process is worse than the threat it guessed at.

## How it decides

- **Processes.** Command-line patterns for LOLBins (`certutil -urlcache`,
  `mshta javascript:`, `regsvr32 /i:scrobj.dll`), a parent-child table for
  Office and PDF readers, execution from a temp directory with hidden window
  flags, and a four-deep ancestor walk. Each match adds to a score out of 100.
- **Files.** Section entropy above 7.2, known packer section names, imports from
  `VirtualAllocEx`/`CreateRemoteThread`/`CryptEncrypt` families, ransom-note
  phrases, and script invocation flags. Thresholds move with the sensitivity
  setting: Normal calls 60 malicious, High 50, Strict 40.
- **Canaries.** The decoy is named to sort first in a directory listing, which
  is what a ransomware walker reaches first. Integrity is a SHA-256 compare,
  and the entropy change is reported with the alert.
- **Bans.** Sliding window over the auth log the host already writes, so a
  failed login that the host did not record cannot be counted.

## Numbers instead of adjectives

Which platforms a release carries is written at the top of every release note,
because it changes. Windows and Linux are built and smoke-tested on every tag.
macOS is built on tags too, but on the shared macOS runners it is best effort: a
job that never gets a runner is a warning in the log rather than a red release,
and that release goes out without a dmg instead of not going out at all. If a
release you want has no macOS build, say so and it will be built again.

- `python -m pytest tests -q`: 372 tests on this branch (2 skipped), about a minute,
no display, no root.
- CI runs the suite on Python 3.10 and 3.12, then `tbd bench --gate` on every
  push. The build fails if idle RSS passes 64 MB, idle CPU passes 1%, or scan
  throughput drops under 30 MB/s.
- `tbd bench` on a single-core container with Python 3.10: 22 MB RSS, 0.0% idle
  CPU, 55 MB/s scan, 0.7 ms per file.
- `tbd status` from a clean venv: 65 ms, about 20 MB RSS.

Run `tbd bench` on the host you care about. The number that matters is the one
your machine prints, not ours.

## Screenshots

![Network](preview/network_1400x880.png)
![Processes](preview/processes_1400x880.png)

Light theme, Arabic, and a 420 px window are in `preview/`. They are generated
from the real interface with `python scripts/capture_previews.py --demo`.

## Headless commands

```
tbd doctor                        check this host before trusting it
tbd bench [--gate]                idle RSS, idle CPU, scan MB/s
tbd status                        what is running, what was blocked
tbd run [--log FILE] [--autokill] protect the host until stopped
tbd scan PATH [PATH ...]          static analysis, exit 1 on a malicious hit
                                  --exclude GLOB, --limit N
tbd update status|check|install|rollback
                                  signed definition bundles
tbd firewall status|rules         firewall state and TBD rules
tbd firewall add --direction in --port 22 --address 1.2.3.4
tbd firewall on|off               hook or unhook the TBD chains
tbd ban list | tbd ban unban IP   brute-force bans
tbd quarantine list|restore|delete
tbd canary plant|clean
tbd feed sync|status              blocklist cache
tbd vpn list|up|down
tbd panel status|start|token
tbd mobile status|start|pair|devices|revoke
tbd service print                 a systemd unit
```

`--dry-run` on `tbd firewall` prints the exact command without running it, and
skips the root check so you can read it first. Every command takes `--json`
where the output has structure. Full reference: [docs/CLI.md](docs/CLI.md).

## Firewall backends

| Platform | Backend | Block by port | Block by address | Block by program | Allow rules |
|---|---|---|---|---|---|
| Windows | PowerShell `NetSecurity` | yes | yes | yes | yes |
| Linux | `iptables`, chains `TBD-IN` / `TBD-OUT` | yes | yes | no | no |
| macOS | `pf` anchor `tbd` | yes | yes | no | no |

Linux and macOS run a blocklist: their default policy is to allow, so an allow
rule would do nothing. The interface says so instead of writing a rule that
cannot work. Details in [docs/FIREWALL.md](docs/FIREWALL.md).

## Limits

These are the honest edges of the design, not a disclaimer paragraph.

- **Not a kernel driver.** Process, connection and persistence checks are
  userland polling. A rootkit that hides from `psutil` is invisible to them.
  The file guard uses OS change events where it can and a 30 second sweep where
  it cannot.
- **Not a signature vendor.** The bundled set is 1 hash, 10 ASCII patterns and
  5 rules. There is no vendor lab. The update path is real: the release public
  key is pinned, CI signs a fresh bundle daily, and an install picks it up on
  its own, but what arrives is assembled from public feeds and is small. Detections are scored heuristics, and heuristics have false positives:
  that is why killing and quarantining are off by default.
- **The blocklist needs an abuse.ch Auth-Key.** Since 21 October 2026 their file
  exports answer HTTP 410 without one. Set `TBD_ABUSE_KEY` (or
  `feeds.auth_key`) and the header is sent for you. Without a key, a sync only
  caches what the keyless source returns, which today is a handful of IPs. A
  sync that would halve the cache is refused rather than written.
- **Quarantine is not always encrypted.** With the optional Rust core it is
  AES-GCM. Without it, a fixed XOR mask that stops execution but is obfuscation,
  not encryption, and the key file sits next to the vault.
- **Linux and macOS are IPv4 only.** Address rules build `iptables` and `pf`
  rules; `ip6tables` is not touched. IPv6 failures are recognised and reported,
  not banned.
- **macOS rules do not survive a reboot on their own.** `pf` only evaluates an
  anchor that `/etc/pf.conf` references. TBD does not edit that file; add the
  two lines from [docs/FIREWALL.md](docs/FIREWALL.md) once.
- **Windows specifics.** The brute-force reader needs an elevated shell for
  event 4625, and the Windows and macOS firewall backends are covered by tests
  on their generated command lines only, never executed in CI.
- **The panel is read-only** and answers private addresses only. It is a status
  view for your phone, not a remote control. The installable phone app is the
  one that can block an address and lift a ban, and only for a phone paired on
  the host.
- **Not an antivirus replacement.** Run it in a VM first, on a machine you can
  rebuild.

## Help wanted

The [roadmap](ROADMAP.md) is the long version. The short list of work that is
open right now:

- **macOS:** make the `pf` anchor survive a reboot, with consent and a backup.
- **Linux:** IPv6 address rules through `ip6tables`, without changing the IPv4
  command lines.
- **Event sources:** ETW on Windows, auditd or eBPF on Linux, Endpoint Security
  on macOS, keeping the polling engines as the fallback.

Issues labelled `good first issue` name the files to touch and the acceptance
criteria, so you can finish one without waiting for a reply. If you want to
work on something bigger, open an issue with the case first and we will scope
it together.

## Contributing

[CONTRIBUTING.md](CONTRIBUTING.md) has the setup, the house rules and what a
reviewable pull request looks like. Bug reports and rule ideas are as welcome as
code.

No bought stars, no bot accounts, no synthetic commits. If you find a claim in
this README that the code does not support, that is a bug in the README and we
want the issue.

## License

[GPL-3.0](LICENSE)
