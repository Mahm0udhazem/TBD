# What TBD actually detects, measured December 2026

Static only. Every file was read, hashed and scanned by TBD's own read-only
scan. Nothing was executed, unpacked into a running context, or opened by any
other program. All of it ran in one disposable Linux container with no access to
anyone's machines, servers or accounts.

This replaces the earlier measurement on 817 benign files, which was too small
to tell a 1% false-positive rate from a 2% one.

## The numbers

Measured at `main` commit `7660a39`, default settings, through the same command a
person runs:

    python TBD.py scan <dir> --json

| Corpus | Files | Verdict MALICIOUS | Verdict SUSPICIOUS |
| --- | --- | --- | --- |
| Real malware, PE only | 847 | 460 (54.3%) | 87 (64.6% including these) |
| Benign Windows PE, outside vendors | 5749 | 0 (0.00%) | 8 (0.14%) |

* **False positives: 0 of 5749 = 0.00%**, with 8 files (0.14%) coming back
  SUSPICIOUS. With no MALICIOUS verdict in 5749 files, the true rate is below
  0.05% at 95% confidence. The set is now large enough to separate 1% from 2%,
  which the previous 817-file set could not.
* **Throughput: 5.6 MB/s and 4.9 files/s** on the benign set, 5.0 MB/s on the
  malware set, single core, end to end through the CLI. This is slower than the
  earlier 13-24 MB/s because the rules now run over every file.
* **The headline is recall on known families, not protection.** The samples are
  2013-2019 malware and the rules are from December 2026. A rule written for a
  family detects that family; it says much less about something new.

## The eight benign files that came back SUSPICIOUS

Each is named so anyone can check the claim:

| File | Why it was flagged |
| --- | --- |
| `RDCMan.exe` | Microsoft's remote desktop manager, packed sections |
| `Winobj.exe`, `Winobj64.exe` | Sysinternals, packed sections |
| `gitwin.bin` | Git for Windows' embedded payload |
| `firefoxesr.exe` | Firefox ESR's self-extracting stub |
| `llvmlite.dll` | sections claim bytes past the end of the file |
| `cv2.pyd` | OpenCV's Python extension, packed |
| `OpenImageDenoise_core.dll` | Blender's denoiser, packed sections |

Every one of them is a legitimately packed or self-extracting binary, which is
the same shape as a packed malware sample. That is the trade the engine makes
here: structure alone can raise a yellow warning, and none of these reached
MALICIOUS.

## Where the benign corpus came from

Nothing was taken from the author's machine. Every file came from an official
vendor download on 9 December 2026:

* Microsoft .NET runtime 8 and SDK 8 for Windows x64 (official `aka.ms` links)
* Blender 4.2.3 portable, VLC 3.0.21 win64, Notepad++ 8.7.1 portable
* Windows installers: 7-Zip, WinSCP, Git for Windows, Python 3.12, Node.js,
  Firefox, Firefox ESR, Thunderbird, Chrome, VS Code, OBS Studio, qBittorrent,
  HandBrake, gVim, WinMerge, Nmap, PuTTY, ffmpeg, Sysinternals Suite
* Native DLLs from PyPI Windows wheels: numpy, pandas, scipy, cryptography,
  pillow, lxml, pyarrow, opencv-python, matplotlib, pyzmq, psutil, aiohttp,
  pydantic-core, grpcio, regex, msgpack

The largest single source is the .NET SDK (3791 of the 5749 files). The per-source
table in the measurement output keeps one vendor from silently dominating the
headline.

## Reproducing it

    python scripts/measure_corpus.py --malware <malware-dir> --benign <benign-dir> \
        --out measurement.json

The script keeps every PE file, drops duplicates by SHA-256, hard-links them into
chunks, scans each chunk with the stock CLI, and writes a JSON file that lists
every file with its verdict, score and findings. That list is the point: the
numbers above can be checked file by file, and the files that were missed are
named rather than summarised.

## What it still misses

The malware corpus is dominated by EquationGroup, 267 of the 847 files and a
large share of the hits. **Excluding EquationGroup the rate is 186 of 573 =
32.5%**, and that is the better guide to how it behaves on a family nobody has
written a rule for. 24 families with three or more samples produced no
MALICIOUS verdict at all. Packed and compressed samples are the other large
group: structure-based scoring cannot see through a packer, which is exactly why
the packed benign files above also raise a warning.
