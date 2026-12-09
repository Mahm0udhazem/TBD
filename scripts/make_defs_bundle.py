"""Build and sign a definition bundle for TBD.

    python scripts/make_defs_bundle.py --generate-key release-key.pem
    python scripts/make_defs_bundle.py --key release-key.pem --out tbd-defs.tar.gz \
        --hashes hashes.txt --patterns patterns.txt --iocs iocs.txt --rules rules.yar

The private key never belongs in the repository. `--generate-key` prints the
public key to pin in core/definitions.py (PUBLIC_KEY_B64) and writes the private
half with 0600 permissions.
"""

import argparse
import base64
import hashlib
import io
import json
import os
import tarfile
import time
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core.definitions import ENGINE_MIN, SCHEMA  # noqa: E402


def generate_key(path: Path) -> str:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    path.write_bytes(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ))
    os.chmod(path, 0o600)
    public = key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return base64.b64encode(public).decode()


def _tar(entries: dict) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            info.mtime = int(time.time())
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def build(hashes: bytes, patterns: bytes, iocs: bytes, rules: bytes,
          key_path: Path, version: str = "", note: str = "",
          extra: dict = None) -> bytes:
    # A bundle may carry only one of the four lists; the ones left out are
    # empty files rather than a crash.
    hashes = hashes or b""
    patterns = patterns or b""
    iocs = iocs or b""
    rules = rules or b""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    def count(data: bytes) -> int:
        return len([line for line in data.decode("utf-8", "replace").splitlines()
                    if line.strip() and not line.startswith("#")])

    payload_files = {
        "hashes.txt": hashes,
        "patterns.txt": patterns,
        "iocs.txt": iocs,
        "rules.yar": rules,
    }
    # Sidecars the client ignores, such as the first-seen date behind each
    # hash, so a bundle can carry its own history forward.
    for name, data in (extra or {}).items():
        payload_files[str(name)] = data
    payload = _tar(payload_files)
    manifest = {
        "schema": SCHEMA,
        "version": version or time.strftime("%Y.%m.%d"),
        "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "engine_min": ENGINE_MIN,
        "counts": {
            "hashes": count(hashes),
            "patterns": count(patterns),
            "iocs": count(iocs),
            "rules": count(rules),
        },
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
    }
    # A bundle that carries no network indicators says so, inside the signed
    # manifest, so an empty list is never mistaken for "there was nothing to
    # block today".
    if note:
        manifest["note"] = str(note)
    manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode()
    key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    # key.sign(), not Ed25519PrivateKey.sign(key, ...): the unbound call returns
    # None on this cryptography version, which made every bundle this script
    # built crash before it was written.
    signature = key.sign(manifest_bytes)
    if not signature:
        raise SystemExit("signing produced nothing; the private key is not usable")
    return _tar({
        "manifest.json": manifest_bytes,
        "manifest.sig": signature,
        "payload.bin": payload,
    })


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Build a signed TBD definition bundle.")
    parser.add_argument("--generate-key", metavar="PATH",
                        help="write a new private key here and print the public key")
    parser.add_argument("--key", help="private key file used to sign")
    parser.add_argument("--out", default="tbd-defs.tar.gz")
    parser.add_argument("--hashes", default="")
    parser.add_argument("--patterns", default="")
    parser.add_argument("--iocs", default="")
    parser.add_argument("--rules", default="")
    parser.add_argument("--version", default="")
    args = parser.parse_args(argv)

    if args.generate_key:
        print(generate_key(Path(args.generate_key)))
        return 0
    if not args.key:
        parser.error("--key is required unless you are generating one")

    def read(path):
        return Path(path).read_bytes() if path else b""

    bundle = build(read(args.hashes), read(args.patterns), read(args.iocs),
                   read(args.rules), Path(args.key), args.version)
    Path(args.out).write_bytes(bundle)
    print(f"wrote {args.out} ({len(bundle)} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
