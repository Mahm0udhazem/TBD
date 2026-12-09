"""Measure TBD's file verdicts on a malware corpus and a benign corpus.

Static only: every file is read, hashed and scanned; nothing is executed,
unpacked into a running context, or opened by anything except this script and
TBD's own read-only scan.

    python scripts/measure_corpus.py --malware /data/mal --benign /data/benign \
        --out measurement.json

Both directories are walked, every PE file (a file starting with MZ) is kept,
duplicates are dropped by SHA-256, and the files are hard-linked into chunks so
each `tbd scan` call stays bounded. Verdicts come from the same CLI a person
runs, with default settings, so the numbers describe the shipped engine and not
a special measurement path.

The output names every file that was flagged, which is the point: a headline
number without the list of what was missed cannot be checked by anyone.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def is_pe(path: Path) -> bool:
    try:
        with open(path, "rb") as handle:
            return handle.read(2) == b"MZ"
    except OSError:
        return False


def collect(root: Path) -> list[dict]:
    """Every PE under root, de-duplicated by SHA-256, with its source group."""
    seen: dict[str, dict] = {}
    for path in sorted(root.rglob("*")):
        if not path.is_file() or not is_pe(path):
            continue
        digest = sha256(path)
        if digest in seen:
            continue
        rel = path.relative_to(root)
        seen[digest] = {
            "path": str(path),
            "rel": str(rel),
            # The first path component is the source: one vendor, one package,
            # one family. That is what the per-source table is built from.
            "source": rel.parts[0] if len(rel.parts) > 1 else "(root)",
            "sha256": digest,
            "size": path.stat().st_size,
        }
    return list(seen.values())


def chunk(files: list[dict], workdir: Path, size: int) -> list[Path]:
    """Copy the files into numbered parts and record where each one landed.

    The scan only ever sees these copies, so its paths have to be mapped back to
    the corpus path or every verdict would look like a file nobody has seen.
    """
    parts = []
    for index in range(0, len(files), size):
        part = workdir / f"part{len(parts):03d}"
        part.mkdir(parents=True)
        for offset, item in enumerate(files[index:index + size]):
            target = part / f"{offset:06d}_{Path(item['rel']).name}"
            try:
                os.link(item["path"], target)
            except OSError:
                shutil.copy2(item["path"], target)
            item["scanned_as"] = str(target.resolve())
        parts.append(part)
    return parts


def scan(parts: list[Path]) -> tuple[dict[str, dict], float, int]:
    flagged: dict[str, dict] = {}
    started = time.time()
    scanned = 0
    for part in parts:
        result = subprocess.run(
            [sys.executable, "TBD.py", "scan", str(part), "--json", "--limit", "100000"],
            cwd=ROOT, capture_output=True, text=True,
        )
        # The CLI exits 1 when it has something to report, the way a linter
        # does, so only a worse exit code is a failure here. pefile's complaints
        # about a deliberately broken sample go to stderr and are not errors.
        if result.returncode not in (0, 1):
            raise SystemExit(f"scan failed on {part} (exit {result.returncode}): "
                             f"{result.stderr[-400:]}")
        payload = json.loads(result.stdout or "{}")
        scanned += int(payload.get("scanned") or 0)
        for row in payload.get("flagged") or []:
            flagged[row["path"]] = row
    return flagged, time.time() - started, scanned


def measure(label: str, root: Path, chunk_size: int) -> dict:
    files = collect(root)
    workdir = Path(tempfile.mkdtemp(prefix=f"tbd-measure-{label}-"))
    try:
        parts = chunk(files, workdir, chunk_size)
        flagged, wall, scanned = scan(parts)
        for item in files:
            row = flagged.get(item.get("scanned_as", ""))
            item["verdict"] = row["verdict"] if row else "CLEAN"
            item["score"] = row.get("score", 0) if row else 0
            item["findings"] = row.get("findings", []) if row else []
            item["sampled"] = bool(row.get("sampled")) if row else False
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
    total_bytes = sum(item["size"] for item in files)
    # The engine reads at most MAX_SCAN_BYTES (32 MB) for signature matching and
    # 64 MB for the heuristics, so a file above those sizes is judged on a
    # prefix or on slices. That belongs next to the rate, not in a footnote.
    oversize = [item for item in files if item["size"] > 32 * 1024 * 1024]
    oversize_64 = [item for item in files if item["size"] > 64 * 1024 * 1024]
    by_source: dict[str, Counter] = defaultdict(Counter)
    for item in files:
        by_source[item["source"]]["files"] += 1
        by_source[item["source"]][item["verdict"]] += 1
    return {
        "label": label,
        "root": str(root),
        "files": files,
        "scanned": scanned,
        "wall_seconds": round(wall, 1),
        "bytes": total_bytes,
        "mb_per_second": round(total_bytes / 1e6 / wall, 1) if wall else 0.0,
        "per_source": {name: dict(counts) for name, counts in sorted(by_source.items())},
        "sampled": {
            "over_32mb_files": len(oversize),
            "over_32mb_bytes": sum(item["size"] for item in oversize),
            "over_64mb_files": len(oversize_64),
            "over_64mb_bytes": sum(item["size"] for item in oversize_64),
            "flagged_and_sampled": sum(1 for item in files if item.get("sampled")),
        },
    }


def summarise(result: dict) -> str:
    files = result["files"]
    total = len(files)
    malicious = sum(1 for item in files if item["verdict"] == "MALICIOUS")
    suspicious = sum(1 for item in files if item["verdict"] == "SUSPICIOUS")
    share = lambda n: f"{100.0 * n / total:.2f}%" if total else "n/a"
    sampled = result["sampled"]
    return (f"{result['label']}: {total} PE files, {result['bytes'] / 1e6:.0f} MB, "
            f"{result['mb_per_second']} MB/s -> MALICIOUS {malicious} ({share(malicious)}), "
            f"SUSPICIOUS {suspicious} ({share(suspicious)}); "
            f"over 32 MB: {sampled['over_32mb_files']} files "
            f"({sampled['over_32mb_bytes'] / 1e6:.0f} MB), "
            f"over 64 MB: {sampled['over_64mb_files']}")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--malware", help="directory of malware samples")
    parser.add_argument("--benign", help="directory of benign files")
    parser.add_argument("--out", default="measurement.json")
    parser.add_argument("--chunk-size", type=int, default=240)
    args = parser.parse_args()
    if not args.malware and not args.benign:
        parser.error("give --malware, --benign, or both")

    report = {
        "measured_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "commit": subprocess.run(["git", "rev-parse", "HEAD"], cwd=ROOT,
                                 capture_output=True, text=True).stdout.strip(),
    }
    # Either side can be measured alone: the benign set changes far more often
    # than the malware set, and re-scanning 847 samples to re-check a false
    # positive rate would only make the test slower to run.
    for label, root in (("malware", args.malware), ("benign", args.benign)):
        if root:
            report[label] = measure(label, Path(root), args.chunk_size)
    Path(args.out).write_text(json.dumps(report, indent=1), encoding="utf-8")
    for label in ("malware", "benign"):
        if label not in report:
            continue
        print(summarise(report[label]))
        for source, counts in report[label]["per_source"].items():
            print(f"  {source:<24} {counts}")
    print(f"written to {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
