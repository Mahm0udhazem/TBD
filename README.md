# TBD

**Offline active defense for Windows, Linux, and macOS: ransomware canary traps, behavioral detection, and one-button network isolation. No account, no cloud, no telemetry.**

> TBD is a research prototype, not a replacement for a real antivirus.
> Try it in a VM first, and keep `auto_kill` off while you are testing.

![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue)
![Platforms](https://img.shields.io/badge/platforms-Windows%20%7C%20Linux%20%7C%20macOS-lightgrey)
![Latest release](https://img.shields.io/github/v/release/Mahm0udhazem/TBD)

## What it does

- **Ransomware canary traps** - decoy files in Desktop, Documents, Downloads,
  and Pictures, named to be encrypted first. If one is touched, TBD compares
  the hash and checks the entropy change, then tries to identify the process
  behind the write.
- **Entropy analysis** - a jump in Shannon entropy from ~4 to above 7 is a
  strong hint a process is encrypting files. A Rust core computes it fast,
  with a pure-Python fallback.
- **Behavioral sentinel** - spots LOLBin patterns such as `powershell -enc`,
  `vssadmin delete shadows`, and Office apps spawning a shell, scoring the
  process chain up to four ancestors.
- **Network watchdog** - flags known reverse-shell ports and script hosts
  making non-standard outbound connections, with an optional per-process
  outbound firewall.
- **Persistence guard** - watches Run keys and the Startup folder.
- **File scanner** - static PE analysis: section entropy, suspicious imports,
  and ransom-note strings, plus a local JSON signature database and YARA-style
  rules for fully offline scans.
- **Live File Guard** - real-time folder watching that scans files as they
  change and quarantines flagged files automatically, entirely offline.
- **Quarantine vault** - AES-GCM encryption when the Rust core is available
  (XOR fallback), with a manifest so files can be restored.
- **Air-gap control** - one button disables the network adapters to isolate
  the host, another brings them back. Needs admin rights.

## Install

Grab a build from the
[latest release](https://github.com/Mahm0udhazem/TBD/releases):

- **Windows**: `TBD_Setup.exe` (installer) or `TBD.exe` (portable)
- **Linux**: `TBD-x86_64.AppImage`
- **macOS**: `TBD.dmg`

The app asks for elevated privileges through the normal OS prompt, because
network isolation and process controls need them.

## Run from source

```bash
git clone https://github.com/Mahm0udhazem/TBD.git
cd TBD
pip install -r requirements.txt
python TBD.py
```

Run it as Administrator if you want the network isolation buttons to work.

## How the canary trick works

Ransomware walks folders in order and encrypts whatever it finds. The decoy
is named so it shows up first. When it gets hit, TBD compares the bytes to
the original and measures the entropy change, tries to attribute the write to
the busiest process, and stops it, but only if `auto_kill` is on.

## Repository layout

```
TBD/
├── core/                  # detection and response engines
│   ├── behavioral_engine.py
│   ├── ransomware_shield.py
│   ├── heuristic_scanner.py
│   ├── network_sentinel.py
│   ├── persistence_guard.py
│   ├── live_watch.py
│   ├── signature_engine.py
│   ├── quarantine.py
│   └── ...
├── ui/
│   ├── app.py             # PySide6 backend exposed to QML
│   └── qml/               # responsive QML interface, English + Arabic (RTL)
├── installer/             # native Windows setup wizard (Inno Setup)
├── assets/                # icons, signatures.json, rules.yar
├── native/                # optional Rust core (entropy, PE analysis, AES-GCM)
└── TBD.py                 # entry point
```

## Build your own exe

```cmd
python -m pip install pyinstaller
python -m PyInstaller --noconsole --onefile --collect-all PySide6 --add-data "assets;assets" --add-data "ui/qml;ui/qml" --name "TBD_Sentinel" TBD.py
```

## Contributing

Issues and pull requests are welcome. Have a look at
[CONTRIBUTING.md](CONTRIBUTING.md) first.

## License

[GPL-3.0](LICENSE)
