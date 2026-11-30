"""Offline signature engine.

Signatures are a local JSON file. Nothing here contacts the network. The Rust
core does the heavy directory walk and hashing when it is available.
"""

import hashlib
import json
import os
from pathlib import Path

try:
    import tbd_core
except ImportError:
    tbd_core = None

DEFAULT_SIGNATURES = Path(__file__).resolve().parent.parent / "assets" / "signatures.json"


def load_signatures(path=None) -> dict:
    source = Path(path) if path else DEFAULT_SIGNATURES
    try:
        with open(source, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return {
            "hashes": list(data.get("hashes", [])),
            "patterns": list(data.get("patterns", [])),
        }
    except Exception:
        return {"hashes": [], "patterns": []}


def scan_path(path, signatures=None) -> dict:
    signatures = signatures or load_signatures()
    if tbd_core is not None:
        try:
            return json.loads(tbd_core.scan_directory(str(path), json.dumps(signatures)))
        except Exception:
            pass
    return _scan_python(path, signatures)


def scan_user_folders(signatures=None) -> dict:
    """Quick offline scan of the folders that matter most."""
    signatures = signatures or load_signatures()
    results = {"scanned": 0, "threats": 0, "results": []}
    folders = [
        Path.home() / name
        for name in ("Desktop", "Documents", "Downloads")
    ]
    for folder in folders:
        if not folder.exists():
            continue
        report = scan_path(folder, signatures)
        results["scanned"] += report.get("scanned", 0)
        results["threats"] += report.get("threats", 0)
        results["results"].extend(report.get("results", []))
    results["results"].sort(key=lambda item: item.get("score", 0), reverse=True)
    results["results"] = results["results"][:50]
    return results


def _scan_python(path, signatures) -> dict:
    hashes = set(signatures.get("hashes", []))
    patterns = [p.lower() for p in signatures.get("patterns", [])]
    scanned = 0
    threats = 0
    findings_all = []
    for root, _dirs, files in os.walk(str(path)):
        for name in files:
            file_path = Path(root) / name
            try:
                data = file_path.read_bytes()
            except Exception:
                continue
            scanned += 1
            if len(data) > 32 * 1024 * 1024:
                continue
            digest = hashlib.sha256(data).hexdigest()
            lower = data.lower()
            findings = []
            score = 0
            if digest in hashes:
                score += 90
                findings.append(f"Known malicious SHA-256: {digest}")
            for pattern in patterns:
                if pattern.encode("utf-8", "ignore") in lower:
                    score += 40
                    findings.append(f"Signature pattern matched: {pattern}")
            if findings:
                threats += 1
                findings_all.append({
                    "path": str(file_path),
                    "sha256": digest,
                    "entropy": 0,
                    "score": min(score, 100),
                    "findings": findings,
                })
    return {"scanned": scanned, "threats": threats, "results": findings_all}
