# 🛡️ TBD — Autonomous Active Defense & Endpoint Sentinel

**NGAV / EDR research project for ISEF 2026** — a local-first, offline endpoint
defense engine that detects zero-day ransomware, living-off-the-land (LOLBin)
abuse, and C2 network activity using behavioral baselines, canary decoy traps,
and Shannon-entropy analysis.

![License](https://img.shields.io/github/license/Mahm0udhazem/TBD)
![Release](https://img.shields.io/github/v/release/Mahm0udhazem/TBD)
![Platform](https://img.shields.io/badge/platform-Windows%2010%2F11-blue)
![Language](https://img.shields.io/badge/language-Python%203.9%2B-yellow)

---

## ⚠️ Read me first

**TBD is an educational / research prototype built for a science fair.** It is
not a substitute for a commercial EDR, a kernel driver, or signature-based
antivirus. Detection is heuristic and polling-based; like every heuristic
system it can produce false positives. Run it in a lab or virtual machine, and
keep `auto_kill` disabled when evaluating it on a machine you care about.

---

## ✨ How it works

### A. Shannon entropy for zero-day cryptor detection
Encrypted and compressed data has a near-uniform byte distribution. TBD
computes Shannon entropy over byte windows and Portable Executable (PE)
sections:

$$H(X) = -\sum_{i=1}^{n} P(x_i) \log_2 P(x_i)$$

- Plaintext documents & source code: `H ≈ 3.5 – 5.5`
- Compiled PE code: `H ≈ 5.8 – 6.5`
- Encrypted / packed / crypted payloads: `H > 7.3` (max 8.0)

### B. Canary decoy trapping
Ransomware crawlers typically walk directories in alphabetical order. TBD
plants high-priority decoy files (`!00_tbd_sentinel_decoy.docx`) so they sort
first and get encrypted before real user data, giving the engine a chance to
react.

### C. Behavioral & network sentinels
LOLBin command-line heuristics, parent-child anomalies, outbound C2 port
watching, and registry/startup persistence monitoring run in background
threads and feed a single alert pipeline.

---

## 🚀 Features

- **Ransomware canary traps + entropy analysis** — `core/ransomware_shield.py`
- **Behavioral process / LOLBin sentinel** — `core/behavioral_engine.py`
- **Heuristic PE & string scanner** — `core/heuristic_scanner.py`
- **Outbound C2 / reverse-shell watchdog** — `core/network_sentinel.py`
- **Registry & startup persistence guard** — `core/persistence_guard.py`
- **XOR-mask quarantine vault** with lossless recovery — `core/quarantine.py`
- **Network air-gap kill-switch & restore** — `core/system_controller.py`
- **Dark-themed dashboard** with English / Arabic (RTL) i18n — `ui/main_window.py`

---

## 📁 Repository layout

```
TBD/
├── core/                    # detection & response engines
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
│   └── main_window.py       # CustomTkinter dashboard
├── tests/
│   ├── test_engine.py       # unit & integration tests
│   └── simulate_attack.py   # safe ISEF demo suite
├── installer/
│   └── installer_gui.py     # setup wizard source
├── scripts/                 # board / presentation / screenshot generators
├── assets/
│   ├── icon.ico
│   ├── logo.png
│   └── screenshots/
├── TBD.py                   # application entry point
├── demo_suite.py
├── requirements.txt
└── README.md
```

---

## 🖼️ Screenshots

![Dashboard](assets/screenshots/tbd_dashboard.png)
![Scanner](assets/screenshots/tbd_scanner.png)
![Processes](assets/screenshots/tbd_processes.png)
![Demo suite](assets/screenshots/tbd_demo_suite.png)

---

## 🔧 Install & run from source

Prerequisites: **Windows 10/11**, **Python 3.9+**.

```bash
git clone https://github.com/Mahm0udhazem/TBD.git
cd TBD
pip install -r requirements.txt
python TBD.py            # run as Administrator for the air-gap feature
```

Run the automated test suite:

```bash
python -m unittest tests/test_engine.py
```

Run the safe attack simulator:

```bash
python tests/simulate_attack.py
```

---

## 📦 Build a standalone .exe

```cmd
python -m pip install pyinstaller
python -m PyInstaller --noconsole --onefile --collect-all customtkinter --name "TBD_Sentinel" TBD.py
```

Prebuilt binaries are attached to each
[GitHub Release](https://github.com/Mahm0udhazem/TBD/releases).

---

## 📄 License

TBD is licensed under the **GNU General Public License v3.0** — see
[LICENSE](LICENSE). Contributions are welcome; see
[CONTRIBUTING.md](CONTRIBUTING.md).

---

## 🙏 Author

Mahmoud Hazem — ISEF 2026, Systems Software / Cybersecurity category.
