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

MB_API = "https://mb-api.abuse.ch/api/v1/"
MAX_SAMPLES = 2000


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
          version: str, out: Path, note: str = "") -> dict:
    import scripts.make_defs_bundle as maker

    blob = maker.build(
        ("\n".join(hashes) + "\n").encode() if hashes else b"",
        ("\n".join(patterns) + "\n").encode() if patterns else b"",
        ("\n".join(iocs) + "\n").encode() if iocs else b"",
        rules,
        key_path,
        version,
        note,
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
    }


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Build and sign today's TBD definitions.")
    parser.add_argument("--out", default="dist/defs.tbd")
    parser.add_argument("--limit", type=int, default=MAX_SAMPLES)
    parser.add_argument("--version", default="")
    args = parser.parse_args(argv)

    auth_key = (os.environ.get("TBD_ABUSE_KEY") or "").strip()
    if not auth_key:
        print("TBD_ABUSE_KEY is not set: MalwareBazaar refuses without it, so "
              "there are no hashes to publish.", file=sys.stderr)
        return 1
    digests = recent_hashes(auth_key, limit=args.limit)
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
        digests["sha256"],
        repository_patterns(),
        iocs,
        rules,
        private_key_path(),
        args.version or time.strftime("%Y.%m.%d"),
        Path(args.out),
        note,
    )
    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
