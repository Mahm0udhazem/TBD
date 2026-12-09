# What TBD actually detects, measured December 2026

Static only. Every file was read, hashed and scanned by TBD's own read-only
scan. Nothing was executed, unpacked into a running context, or opened by any
other program. All of it ran in one disposable Linux container with no access to
anyone's machines, servers or accounts.

This replaces the 817-file measurement, which was too small to tell a 1% false
positive rate from a 2% one, and the 5749-file measurement that followed it,
which was large enough but had one vendor at 66% of the set. The benign set here
is rebalanced: no vendor is more than a quarter of it.

## The numbers

Measured at `main` commit `6e07a66`, default settings, through the same command a
person runs:

    python TBD.py scan <dir> --json

| Corpus | Files | Verdict MALICIOUS | Verdict SUSPICIOUS |
| --- | --- | --- | --- |
| Real malware, PE only | 847 | 460 (54.3%) | 87 (64.6% including these) |
| Benign Windows PE, outside vendors | 2374 | 0 (0.00%) | 16 (0.67%) |

* **False positives: 0 of 2374 = 0.00%**, with 16 files (0.67%) coming back
  SUSPICIOUS. With no MALICIOUS verdict in 2374 files, the true rate is below
  0.13% at 95% confidence.
* **Read this with the rate: part of it was measured on the first 32 MB of large
  files.** The engine reads at most 32 MB of a file for signature matching and
  64 MB for the heuristics (`MAX_SCAN_BYTES`), so anything larger is judged on a
  prefix or on slices. In this set 26 of the 2374 files are over 32 MB, and they
  hold 2548 MB of the 4311 MB scanned. Seven of the sixteen SUSPICIOUS verdicts
  are on files in that group, and those entries carry `"sampled": true` in the
  JSON. The MALICIOUS rate is not affected in the same way, because a whole-file
  hash is still computed for a large file; a large benign file whose only
  evidence would sit past the 32 MB mark would be missed, and none of these
  sixteen turned on that.
* **Throughput: 5.6 MB/s and 3.1 files/s** on the benign set, 5.0 MB/s on the
  malware set, single core, end to end through the CLI. This is slower than the
  earlier 13-24 MB/s because the rules now run over every file.
* **The headline is recall on known families, not protection.** The samples are
  2013-2019 malware and the rules are from December 2026. A rule written for a
  family detects that family; it says much less about something new.

## What it still misses

The 54.3% is the average over a corpus that is not a fair sample of malware in
the wild. Two numbers say more:

* Excluding the EquationGroup block (267 of the 847 samples), detection is
  **186 of 573 = 32.5%**. That is the better guide to a family the engine has
  never seen.
* **24 families with three or more samples got zero detections.** Unwritten
  families and packed samples are the biggest hole: the engine has rules for the
  families someone wrote rules for.

Every miss is named in the measurement JSON, so the claim can be checked family
by family rather than taken on trust.

## The sixteen benign files that came back SUSPICIOUS

Each is named so anyone can check the claim:

| File | Source | Why it was flagged |
| --- | --- | --- |
| `OpenImageDenoise_core.dll` | Blender | high entropy section, TLS callbacks |
| `firefoxesr.exe` | Firefox ESR installer | UPX stub, high entropy resources |
| `gitwin.bin` | Git for Windows installer | empty-raw sections, high entropy resources |
| `RDCMan.exe` | Sysinternals | injection imports, `OutputDebugStringA` |
| `Winobj.exe`, `Winobj64.exe` | Sysinternals | injection and anti-debug imports |
| `pgAdmin4.exe` | PostgreSQL | sections claim bytes past the end of the file |
| `postgres.exe` | PostgreSQL | injection imports, ordinal-only imports |
| `libcurl.dll` | PostgreSQL | crypto and anti-debug imports |
| `odbc.pyd`, `dde.pyd`, `win32uiole.pyd`, `win32ui.pyd`, `Pythonwin.exe` | PostgreSQL | ordinal-only and anti-debug imports |
| `cv2.pyd` | OpenCV wheel | sections claim bytes past the end of the file |
| `llvmlite.dll` | llvmlite wheel | sections claim bytes past the end of the file |

Every one is a legitimate binary whose shape matches something malicious: a
packer stub, a runtime that imports by ordinal, or section headers that describe
more than the file contains. That is the trade the engine makes here. None of
them reached MALICIOUS.

## Where the benign corpus came from

Nothing was taken from the author's machine. Every file came from an official
vendor download on 9 December 2026, de-duplicated by SHA-256:

| Source group | Files | Share | What it is |
| --- | --- | --- | --- |
| microsoft | 593 | 25.0% | .NET 8 runtime, a slice of the .NET 8 SDK, Sysinternals Suite |
| vlc | 371 | 15.6% | VLC 3.0.21 win64 |
| postgresql | 323 | 13.6% | PostgreSQL 17.2 Windows binaries (EDB build) |
| pypi-pyd | 245 | 10.3% | native `.pyd` from PyPI Windows wheels |
| blender | 243 | 10.2% | Blender 4.2.3 portable |
| qt-pyside | 216 | 9.1% | Qt 6.8.1, PySide6 Essentials wheel |
| pypi-wheels | 123 | 5.2% | native DLLs from PyPI Windows wheels |
| obs-studio | 89 | 3.7% | OBS Studio 33.0.3 win64 |
| audacity | 85 | 3.6% | Audacity 4.0.2 x86_64 |
| mariadb | 62 | 2.6% | MariaDB 11.4.4 winx64 |
| installers | 13 | 0.5% | whole installers: 7-Zip, Chrome, Firefox, Git, Nmap, OBS, PuTTY, qBittorrent, HandBrake, gVim, ffmpeg, Notepad++, WinSCP |
| notepadpp | 7 | 0.3% | Notepad++ 8.7.1 portable |
| old | 4 | 0.2% | Temurin, Go, Rust and CMake installers |

**How the balance was made, so it can be argued with.** The set is capped by
count: no vendor above a quarter of the total, and Microsoft counted as one
vendor (runtime, SDK and Sysinternals together). The non-Microsoft files came to
1781, so Microsoft was capped at 593. Inside that cap the runtime (182) and
Sysinternals (157) are kept whole and the .NET SDK contributes 254 of its 3008
files, picked by SHA-256 order of the file's content so the choice is
deterministic and not cherry-picked. The script that does this is
`scripts/balance_benign.py`.

The cost of the cap is stated plainly: this set no longer covers every binary in
the .NET SDK, and it dropped the ASP.NET Core assemblies from the earlier run.
What it buys is a false-positive rate that is not one vendor's runtime with
guests.

## Reproducing it

    python scripts/measure_corpus.py --benign <benign-dir> --out measurement.json
    python scripts/measure_corpus.py --malware <malware-dir> --out measurement.json

Either side can be measured alone; give both to measure both. The script keeps
every PE file, drops duplicates by SHA-256, hard-links them into chunks, scans
each chunk with the stock CLI, and writes a JSON file that lists every file with
its verdict, score, findings and whether it was sampled. That list is the point:
the numbers above can be checked file by file, and the files that were missed are
named rather than summarised.
