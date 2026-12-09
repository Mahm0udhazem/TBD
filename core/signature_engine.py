"""Offline signature and blocklist matching.

Signatures are local: a JSON file of hashes and ASCII patterns plus a small
YARA-style rule file. Nothing here contacts the network. A downloaded
blocklist is treated exactly the same way once it is cached locally; see
core/feeds.py for the download step.
"""

import hashlib
import json
import os
from pathlib import Path

try:
    import tbd_core
except ImportError:
    tbd_core = None

BASE_DIR = Path(__file__).resolve().parent.parent
DEFAULT_SIGNATURES = BASE_DIR / "assets" / "signatures.json"
LOCAL_SIGNATURES = BASE_DIR / "assets" / "signatures.local.json"
DEFAULT_RULES = BASE_DIR / "assets" / "rules.yar"
MAX_SCAN_BYTES = 32 * 1024 * 1024


def installed_bundle() -> dict:
    """The definition bundle `tbd update apply` installed, if there is one.

    The set shipped in the repository is a seed. The bundle is the thing that
    gets updated, so it has to be read here: until this existed, `tbd update
    apply` could install a bundle with a thousand hashes and the scanner would
    carry on matching the seed file it shipped with, which is a clean result
    nobody should trust.
    """
    try:
        from core import definitions

        current = definitions.defs_dir() / "current"
        if not current.exists():
            return {}

        def lines(name):
            path = current / name
            if not path.exists():
                return []
            text = path.read_text(encoding="utf-8", errors="replace")
            return [line.strip() for line in text.splitlines()
                    if line.strip() and not line.strip().startswith("#")]

        rules_path = current / "rules.yar"
        return {
            "hashes": lines("hashes.txt"),
            "md5": lines("md5.txt"),
            "sha1": lines("sha1.txt"),
            "patterns": lines("patterns.txt"),
            "rules": (rules_path.read_text(encoding="utf-8", errors="replace")
                      if rules_path.exists() else ""),
        }
    except Exception:
        return {}


def load_signatures(path=None) -> dict:
    """Load the local hash and pattern set.

    `hashes` stays the SHA-256 list so an existing user file keeps working;
    `md5` and `sha1` are additional lists, because the public IOC feeds that
    are worth having publish all three and a sample is often catalogued under
    the older digest only.
    """
    source = Path(path) if path else DEFAULT_SIGNATURES
    try:
        with open(source, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        rules = DEFAULT_RULES.read_text(encoding="utf-8") if DEFAULT_RULES.exists() else ""
        hashes = [str(item).lower() for item in data.get("hashes", [])]
        md5 = [str(item).lower() for item in data.get("md5", [])]
        sha1 = [str(item).lower() for item in data.get("sha1", [])]
        patterns = list(data.get("patterns", []))
        sources = list(data.get("sources", []))
        # Hashes the user is entitled to use live beside the shipped file and
        # are merged at load time, so the repository itself carries no
        # third-party data it cannot licence.
        local = LOCAL_SIGNATURES if path is None else Path(path).with_name("signatures.local.json")
        if local.exists():
            try:
                extra = json.loads(local.read_text(encoding="utf-8"))
                hashes += [str(item).lower() for item in extra.get("hashes", [])]
                md5 += [str(item).lower() for item in extra.get("md5", [])]
                sha1 += [str(item).lower() for item in extra.get("sha1", [])]
                patterns += list(extra.get("patterns", []))
                sources += list(extra.get("sources", []))
            except Exception:
                pass
        bundle = installed_bundle() if path is None else {}
        if bundle:
            hashes += [str(item).lower() for item in bundle.get("hashes", [])]
            md5 += [str(item).lower() for item in bundle.get("md5", [])]
            sha1 += [str(item).lower() for item in bundle.get("sha1", [])]
            patterns += list(bundle.get("patterns", []))
            if bundle.get("rules"):
                rules = bundle["rules"]
            sources.append("installed bundle")
        return {
            "hashes": sorted(set(hashes)),
            "md5": sorted(set(md5)),
            "sha1": sorted(set(sha1)),
            "patterns": patterns,
            "rules": rules,
            "sources": sources,
        }
    except Exception:
        return {"hashes": [], "md5": [], "sha1": [], "patterns": [], "rules": ""}


def check_bytes(data: bytes, signatures: dict = None, digest: str = None,
                digests: dict = None) -> dict:
    """Match one buffer against hashes, patterns and local rules.

    `digest`/`digests` let a caller that streamed a large file supply the hash
    of the whole file, so a sampled read still matches hash signatures
    correctly. The result carries `kinds`, a count per kind of evidence, so a
    caller can weigh a hash match and a string match differently instead of
    taking whichever number is larger.
    """
    signatures = signatures or load_signatures()
    digests = dict(digests or {})
    if digest:
        digests.setdefault("sha256", digest)
    digests.setdefault("sha256", hashlib.sha256(data).hexdigest())
    findings = []
    score = 0
    kinds = {"hash": 0, "pattern": 0}

    for algorithm, key in (("sha256", "hashes"), ("md5", "md5"), ("sha1", "sha1")):
        value = digests.get(algorithm)
        known = signatures.get(key) or ()
        if value and value in known:
            score += 90
            kinds["hash"] += 1
            findings.append(f"Known malicious {algorithm.upper()}: {value}")

    lower = data.lower()
    for pattern in signatures.get("patterns", ()):
        needle = pattern.encode("utf-8", "ignore")
        if needle and needle in lower:
            score += 20
            kinds["pattern"] += 1
            findings.append("Signature pattern matched: " + pattern)

    if tbd_core is not None and signatures.get("rules"):
        try:
            matched = json.loads(tbd_core.match_rules(data, signatures["rules"]))
            for rule in matched:
                score += 60
                strings = ", ".join(rule.get("matched_strings", []))
                findings.append(f"Rule matched: {rule.get('name', '?')} ({strings})")
        except Exception:
            pass
    return {"sha256": digests.get("sha256", ""), "findings": findings,
            "score": min(score, 100), "kinds": kinds}


def check_file(path, signatures: dict = None) -> dict:
    """Check one file without reading all of it into memory.

    Anything larger than the cap is hashed by streaming the whole file, but
    pattern and rule matching only see the first slice. The result says so,
    because a pattern that lives at the end of a 2 GB file was not looked for.
    """
    target = Path(path)
    signatures = signatures or load_signatures()
    wanted = [("sha256", "hashes"), ("md5", "md5"), ("sha1", "sha1")]
    wanted = [(algorithm, key) for algorithm, key in wanted if signatures.get(key)]
    try:
        info = target.stat()
        with open(target, "rb") as handle:
            data = handle.read(MAX_SCAN_BYTES)
            sampled = info.st_size > len(data)
            digests = {}
            if sampled:
                # The hash has to cover the whole file even when the pattern
                # and rule pass only saw the first slice.
                streams = {algorithm: hashlib.new(algorithm) for algorithm, _ in wanted}
                for stream in streams.values():
                    stream.update(data)
                while True:
                    chunk = handle.read(4 * 1024 * 1024)
                    if not chunk:
                        break
                    for stream in streams.values():
                        stream.update(chunk)
                digests = {algorithm: stream.hexdigest()
                           for algorithm, stream in streams.items()}
    except Exception as exc:
        return {"sha256": "", "findings": [f"Unreadable: {exc}"], "score": 0,
                "kinds": {"hash": 0, "pattern": 0}}
    result = check_bytes(data, signatures, digests=digests)
    if sampled:
        result["sampled"] = True
        result["scanned_bytes"] = len(data)
        result["filesize_bytes"] = info.st_size
    return result


def scan_path(path, signatures: dict = None) -> dict:
    signatures = signatures or load_signatures()
    if tbd_core is not None:
        try:
            return json.loads(tbd_core.scan_directory(str(path), json.dumps(signatures)))
        except Exception:
            pass
    return _scan_python(path, signatures)


def scan_user_folders(signatures: dict = None) -> dict:
    """Quick pass over the folders that matter on a workstation."""
    signatures = signatures or load_signatures()
    results = {"scanned": 0, "threats": 0, "results": []}
    for name in ("Desktop", "Documents", "Downloads"):
        folder = Path.home() / name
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
    hashes = set(signatures.get("hashes", ()))
    patterns = [item.lower() for item in signatures.get("patterns", ())]
    scanned = 0
    threats = 0
    findings_all = []
    for root, _dirs, files in os.walk(str(path)):
        for name in files:
            file_path = Path(root) / name
            try:
                if file_path.stat().st_size > MAX_SCAN_BYTES:
                    continue
                data = file_path.read_bytes()
            except Exception:
                continue
            scanned += 1
            digest = hashlib.sha256(data).hexdigest()
            lower = data.lower()
            findings = []
            score = 0
            if digest in hashes:
                score += 90
                findings.append("Known malicious SHA-256: " + digest)
            for pattern in patterns:
                needle = pattern.encode("utf-8", "ignore")
                if needle and needle in lower:
                    score += 40
                    findings.append("Signature pattern matched: " + pattern)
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
