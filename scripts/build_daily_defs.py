"""Build the signed definition bundle the daily workflow publishes.

The repository carries a seed set. This script turns today's data into the
bundle a stock install downloads: hashes from MalwareBazaar, the blocklist from
the feed cache, and the pattern and rule files that ship in the repository.

It is signed with the release key from TBD_DEFS_PRIVATE_KEY. Without that key
there is no bundle, because an unsigned one is worthless: the client refuses it
and should.
"""

import argparse
import json
import os
import sys
import tempfile
import time
import urllib.parse
import urllib.request
from pathlib import Path

BASE = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE))

from core.definitions import DEFAULT_BUNDLE_URL  # noqa: E402

MB_API = "https://mb-api.abuse.ch/api/v1/"
MAX_SAMPLES = 2000

# A signature set that shrinks because one day's feed page was short makes a
# machine less protected after an update than before it, and nobody notices.
# So today's page is added to what the last bundle already carried, and entries
# leave on a rule that can be stated: nothing older than MAX_AGE_DAYS, and if
# the set still exceeds MAX_HASHES the oldest go first. At 65 bytes a line the
# cap is about 3.3 MB of hashes, so the bundle cannot grow without bound.
MAX_AGE_DAYS = 30
MAX_HASHES = 50000


def recent_hashes(auth_key: str, limit: int = MAX_SAMPLES, timeout: int = 60) -> dict:
    """Today's recent samples from MalwareBazaar."""
    body = urllib.parse.urlencode({"query": "get_recent", "selector": "time"}).encode()
    request = urllib.request.Request(MB_API, data=body, headers={
        "Auth-Key": auth_key,
        "User-Agent": "TBD-defs/1.0",
    })
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = json.loads(response.read().decode("utf-8", "replace"))
    status = payload.get("query_status")
    if status != "ok":
        raise RuntimeError(f"MalwareBazaar answered {status!r}")
    digests = {"sha256": [], "md5": [], "sha1": []}
    for item in payload.get("data") or []:
        if item.get("sha256_hash"):
            digests["sha256"].append(str(item["sha256_hash"]).lower())
        if item.get("md5_hash"):
            digests["md5"].append(str(item["md5_hash"]).lower())
        if item.get("sha1_hash"):
            digests["sha1"].append(str(item["sha1_hash"]).lower())
    return {name: values[:limit] for name, values in digests.items()}


def previous_set(source: str) -> dict:
    """Hash -> first-seen date, from the bundle that is already published.

    The date lives in the payload as hashes_meta.json so it survives the only
    state CI has: the last published bundle.
    """
    from core import definitions

    try:
        bundle = definitions.read_bundle(source)
    except Exception:
        return {}
    files = bundle["files"]
    meta = {}
    if "hashes_meta.json" in files:
        try:
            meta = json.loads(files["hashes_meta.json"].decode("utf-8", "replace"))
        except Exception:
            meta = {}
    out = {}
    for line in files.get("hashes.txt", b"").decode("utf-8", "replace").splitlines():
        digest = line.strip()
        if digest and not digest.startswith("#"):
            out[digest] = str(meta.get(digest, ""))
    return out


def merge_hashes(previous: dict, todays: list, today: str,
                 cap: int = MAX_HASHES, max_age_days: int = MAX_AGE_DAYS) -> tuple:
    """Yesterday's set plus today's page, aged out and capped. Never smaller
    than yesterday's set unless something actually aged out."""
    from datetime import date, timedelta

    today = str(today).replace(".", "-")   # the bundle version reads 2026.12.09
    cutoff = date.fromisoformat(today) - timedelta(days=max_age_days)
    merged = {str(h): str(d or today).replace(".", "-") for h, d in previous.items()}
    for digest in todays:
        merged.setdefault(str(digest), today)
    kept = {}
    for digest, stamp in merged.items():
        try:
            if date.fromisoformat(stamp.replace(".", "-")) < cutoff:
                continue
        except ValueError:
            pass
        kept[digest] = stamp
    ordered = sorted(kept.items(), key=lambda pair: (pair[1], pair[0]))
    if len(ordered) > cap:
        ordered = ordered[-cap:]
    return [digest for digest, _ in ordered], dict(ordered)


def cached_blocklist() -> list:
    from core.feeds import Feeds

    return sorted(Feeds().load()["entries"])


def repository_patterns() -> list:
    try:
        data = json.loads((BASE / "assets" / "signatures.json").read_text(encoding="utf-8"))
    except Exception:
        return []
    return [str(item) for item in data.get("patterns", []) if str(item).strip()]


def private_key_path() -> Path:
    raw = os.environ.get("TBD_DEFS_PRIVATE_KEY", "").strip()
    if not raw:
        raise SystemExit(
            "TBD_DEFS_PRIVATE_KEY is not set. The bundle cannot be signed, and an "
            "unsigned bundle is refused by every install, so nothing is built."
        )
    import base64

    if "BEGIN" in raw:
        text = raw
    else:
        text = base64.b64decode(raw).decode()
    handle = tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False)
    handle.write(text)
    handle.close()
    os.chmod(handle.name, 0o600)
    return Path(handle.name)


def build(hashes: list, patterns: list, iocs: list, rules: bytes, key_path: Path,
          version: str, out: Path, note: str = "", hashes_meta: dict = None,
          previous: dict = None) -> dict:
    import scripts.make_defs_bundle as maker

    blob = maker.build(
        ("\n".join(hashes) + "\n").encode() if hashes else b"",
        ("\n".join(patterns) + "\n").encode() if patterns else b"",
        ("\n".join(iocs) + "\n").encode() if iocs else b"",
        rules,
        key_path,
        version,
        note,
        extra={"hashes_meta.json": json.dumps(hashes_meta or {}, sort_keys=True).encode()},
    )
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(blob)
    return {
        "out": str(out),
        "bytes": len(blob),
        "hashes": len(hashes),
        "patterns": len(patterns),
        "iocs": len(iocs),
        "rules": len([line for line in rules.decode("utf-8", "replace").splitlines() if line.strip()]),
        "note": note,
        "carried": len(previous or {}),
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Build and sign today's TBD definitions.")
    parser.add_argument("--out", default="dist/defs.tbd")
    parser.add_argument("--limit", type=int, default=MAX_SAMPLES)
    parser.add_argument("--version", default="")
    parser.add_argument("--previous", default="",
                        help="bundle to carry hashes forward from (default: the "
                             "published one)")
    args = parser.parse_args(argv)

    auth_key = (os.environ.get("TBD_ABUSE_KEY") or "").strip()
    if not auth_key:
        print("TBD_ABUSE_KEY is not set: MalwareBazaar refuses without it, so "
              "there are no hashes to publish.", file=sys.stderr)
        return 1
    digests = recent_hashes(auth_key, limit=args.limit)
    version = args.version or time.strftime("%Y.%m.%d")
    source = args.previous or DEFAULT_BUNDLE_URL
    carried = previous_set(source)
    hashes, hashes_meta = merge_hashes(carried, digests["sha256"], version)
    if not digests["sha256"]:
        print("MalwareBazaar returned no samples; refusing to publish an empty set.",
              file=sys.stderr)
        return 1

    iocs = cached_blocklist()
    if iocs:
        note = ""
    else:
        note = ("No network indicators in this bundle: the abuse.ch blocklist "
                "needs an API key this build did not have, so only file hashes, "
                "patterns and rules are covered.")
    rules_path = BASE / "assets" / "rules.yar"
    rules = rules_path.read_bytes() if rules_path.exists() else b""
    result = build(
        hashes,
        repository_patterns(),
        iocs,
        rules,
        private_key_path(),
        version,
        Path(args.out),
        note,
        hashes_meta,
        carried,
    )
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
