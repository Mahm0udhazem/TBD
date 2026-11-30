# TBD

TBD is a small offline security tool for Windows, Linux, and macOS. It watches for ransomware
behavior, suspicious command lines, odd outbound connections, and new startup
entries. Everything runs on the machine itself. There is no account, no cloud,
and no telemetry.

This is a research prototype, not a real antivirus. Don't rely on it to protect
a machine you actually care about. Try it in a VM first, and keep `auto_kill`
off while you are testing it.

## What it does

- Ransomware canary traps: it drops decoy files in Desktop, Documents,
  Downloads, and Pictures. If one gets touched, TBD checks the hash and the
  entropy change, then tries to work out which process did it.
- Entropy checks: encrypted and packed data has high Shannon entropy, so a jump
  from around 4 to above 7 is a decent hint that something is encrypting files.
- Behavioral sentinel: it looks for LOLBin patterns such as `powershell -enc`,
  `vssadmin delete shadows`, or Office apps spawning a shell.
- Network watchdog: it flags known reverse-shell ports and script hosts making
  non-standard outbound connections.
- Persistence guard: it keeps an eye on Run keys and the Startup folder.
- File scanner: static PE check with section entropy, suspicious imports, and
  ransom-note strings.
- Offline signatures: a local JSON database of hashes and patterns plus local
  YARA-style rules, evaluated by the Rust core with a "Quick offline scan"
  action. No network access.
- Per-process firewall: optionally block outbound traffic for any process that
  opens a suspicious connection.
- Live File Guard: real-time folder watching that scans files as they change
  and quarantines threats automatically, entirely offline.
- Quarantine vault: it encrypts files with AES-GCM when the Rust core is
  available, with an XOR fallback, and keeps a manifest for restore.
- Air-gap control: one button disables your network adapters if you need to
  isolate the host, and another brings them back. Needs admin rights.

## Get it

Grab a build from the
[latest release](https://github.com/Mahm0udhazem/TBD/releases/latest):

- Windows: `TBD_Setup.exe` (installer) or `TBD.exe` (portable)
- Linux: `TBD-x86_64.AppImage`
- macOS: `TBD.dmg`

The app asks for elevated privileges when it starts through the normal OS
prompt, because the network isolation and process controls need them.

To run from source:

```bash
git clone https://github.com/Mahm0udhazem/TBD.git
cd TBD
pip install -r requirements.txt
python TBD.py
```

Run it as Administrator if you want the network isolation buttons to work.

## How the canary trick works

Ransomware usually walks folders in order and encrypts whatever it finds. The
decoy is named so it shows up first. When it gets hit, TBD compares the bytes
to the original and measures the entropy change. It then attributes the write
to the busiest process and stops it, but only if `auto_kill` is on.

## Repository layout

```
TBD/
├── core/                  # detection and response engines
│   ├── behavioral_engine.py
│   ├── ransomware_shield.py
│   ├── heuristic_scanner.py
│   ├── network_sentinel.py
│   ├── persistence_guard.py
│   ├── quarantine.py
│   ├── system_controller.py
│   ├── settings_manager.py
│   └── i18n.py
├── ui/
│   ├── app.py             # PySide6 backend exposed to QML
│   ├── main_window.py     # legacy CustomTkinter dashboard
│   └── qml/               # responsive QML interface
├── installer/
│   └── tbd_installer.iss   # native Windows setup wizard
├── assets/
│   ├── icon.ico
│   ├── logo.svg
│   ├── logo.png
│   ├── signatures.json
│   └── rules.yar
├── native/                # optional Rust core (entropy and PE analysis)
├── TBD.py                 # application entry point
├── requirements.txt
├── CHANGELOG.md
├── CONTRIBUTING.md
├── LICENSE
└── README.md
```

## Build your own exe

```cmd
python -m pip install pyinstaller
python -m PyInstaller --noconsole --onefile --collect-all PySide6 --add-data "assets;assets" --add-data "ui/qml;ui/qml" --name "TBD_Sentinel" TBD.py
```

## License and contributions

GPL-3.0. See [LICENSE](LICENSE). Issues and pull requests are welcome; have a
look at [CONTRIBUTING.md](CONTRIBUTING.md) first.
