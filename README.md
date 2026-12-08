# TBD

**Offline endpoint defense for servers and workstations.** Canary traps for
ransomware, process and connection heuristics, a persistence guard, a
quarantine vault, and firewall control with a brute-force guard, all running
locally. No account, no cloud, no telemetry.

The same engines run behind a desktop interface or as a headless service, so a
512 MB VPS gets the same protection as a laptop without loading a single line of
Qt.

![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue)
![Platforms](https://img.shields.io/badge/platforms-Linux%20%7C%20Windows%20%7C%20macOS-lightgrey)
![Latest release](https://img.shields.io/github/v/release/Mahm0udhazem/TBD)

> TBD is a heuristic defense layer, not an antivirus engine with a vendor lab
> behind it. Detections are scored heuristics. Try it in a VM first, and keep
> `auto_kill` off while you test.

## What it does

| | |
|---|---|
| **Ransomware canaries** | Decoy files in the folders you choose. A change to the bytes, or a deletion, trips the trap and TBD attributes the write to a process. |
| **Process behavior** | Scores running processes on command-line patterns and parent lineage, up to four ancestors (Office spawning a shell, `vssadmin delete shadows`, encoded PowerShell). |
| **Outbound connections** | Flags reverse-shell ports and script hosts opening outbound connections, with optional per-program blocking on Windows. |
| **Persistence guard** | Reports new autostart entries: registry run keys on Windows, `~/.config/autostart` on Linux, LaunchAgents on macOS. |
| **File scanner** | Static analysis: section entropy, import tables, ransom-note strings, local hashes and YARA-style rules. No network. |
| **Live file guard** | Scans a file when it changes, only for types that can execute, and quarantines a match. |
| **Quarantine vault** | AES-GCM (through the optional Rust core) with the original path recorded, so a false positive can be put back. |
| **Firewall control** | Rules you can see and delete from the interface: block a port, an address or a program. TBD only ever touches its own rules. |
| **Brute-force guard** | Reads the authentication log, bans an address after repeated failures, expires the ban on its own. |
| **Host isolation** | One action drops every network interface; another brings them back. |
| **WireGuard** | Start and stop tunnel configurations that already exist on the host. |
| **Local web panel** | Read-only status page for a phone on the same network. Off by default. |
| **Telegram alerts** | Optional, off by default, and the only feature that sends anything off the host. |

## Screenshots

![Overview](preview/overview_1400x880.png)
![Network](preview/network_1400x880.png)
![Processes](preview/processes_1400x880.png)

Light theme, Arabic, and a 420 px window are in `preview/` too. They are
generated with `python scripts/capture_previews.py --demo` and checked by eye
before each release.

## Install and run

Desktop:

```bash
git clone https://github.com/Mahm0udhazem/TBD.git
cd TBD
pip install -r requirements.txt
python TBD.py
```

Server, no display, no Qt:

```bash
python TBD.py status
sudo python TBD.py run --log /var/log/tbd.log
```

Or as a service:

```bash
python TBD.py service print | sudo tee /etc/systemd/system/tbd.service
sudo systemctl enable --now tbd
```

Prebuilt packages: `TBD_Setup.exe` and a portable folder for Windows,
`TBD-x86_64.AppImage` for Linux, `TBD.dmg` for macOS, from the
[releases page](https://github.com/Mahm0udhazem/TBD/releases).

Firewall rules, network isolation and the brute-force guard need administrator
or root rights. Without them TBD still runs, and says which parts are off.

## Headless commands

```
tbd doctor                        check this host before trusting it
tbd bench [--gate]                idle RSS, idle CPU, scan MB/s
tbd status                        what is running, what was blocked
tbd run [--log FILE] [--autokill] protect the host until stopped
tbd scan PATH [PATH ...]          static analysis, exit 1 on a malicious hit
                                  --exclude GLOB, --limit N
tbd firewall status|rules         firewall state and TBD rules
tbd firewall add --direction in --port 22 --address 1.2.3.4
tbd firewall on|off               hook or unhook the TBD chains
tbd ban list | tbd ban unban IP   brute-force bans
tbd quarantine list|restore|delete
tbd canary plant|clean
tbd feed sync|status              blocklist cache
tbd vpn list|up|down
tbd panel status|start|token
tbd service print                 a systemd unit
```

`--dry-run` on `tbd firewall` prints the exact command without running it.
See [docs/CLI.md](docs/CLI.md) for the full reference.

## Firewall backends

| Platform | Backend | Block by port | Block by address | Block by program | Allow rules |
|---|---|---|---|---|---|
| Windows | PowerShell `NetSecurity` | yes | yes | yes | yes |
| Linux | `iptables`, chains `TBD-IN` / `TBD-OUT` | yes | yes | no | no |
| macOS | `pf` anchor `tbd` | yes | yes | no | no |

Linux and macOS run a blocklist: their default policy is to allow, so an allow
rule would do nothing. The interface says so instead of writing a rule that
cannot work. Details in [docs/FIREWALL.md](docs/FIREWALL.md).

## How the canary trick works

Ransomware walks folders in order and encrypts what it finds. The decoy is
named to sort first. When it is touched, TBD compares the bytes, measures the
entropy change, and looks for the process that wrote the most during the last
poll window. If `auto_kill` is on, that process is ended.

## What TBD is not

- Not a kernel driver. Detection is userland polling, not ETW, auditd or
  Endpoint Security events. A rootkit that hides itself from `psutil` is
  invisible to it.
- Not a signature vendor. The bundled hash list is tiny on purpose; the point
  is detection without one.
- Not a VPN service. It starts tunnels that already exist and does not create
  keys or run a server.
- Not a mobile app. The desktop build is PySide6; Android and iOS need separate
  native applications, which the roadmap keeps as separate work.

## Layout

```
TBD/
├── core/                 detection, response, firewall, headless CLI
│   ├── engines.py        builds and runs the shields
│   ├── firewall.py       firewall backends, TBD rules only
│   ├── intrusion.py      brute-force guard
│   ├── cli.py            headless commands
│   └── ...
├── ui/
│   ├── app.py            Qt bridge
│   └── qml/              interface, English and Arabic (RTL)
├── native/               optional Rust core: entropy, PE, rules, AES-GCM
├── tests/                pytest suite, runs without a display
├── docs/                 CLI and firewall reference
├── packaging/            systemd unit
└── TBD.py                entry point, desktop or headless
```

## Tests

```bash
pip install pytest
python -m pytest tests -q
```

The suite covers the firewall command builders, settings migration, the
brute-force parser, the scanner, the blocklist cache and the CLI. The Windows
and macOS firewall paths are checked by inspecting the commands they generate;
they are not executed in CI, and this file does not pretend otherwise.

## Contributing

Issues and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) has the
setup and the house rules.

## License

[GPL-3.0](LICENSE)
