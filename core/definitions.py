"""Signed definition bundles, installed atomically and reversible.

A bundle is a tar.gz holding a manifest, a hash table, a pattern list, IOC
lists and a rule pack. The manifest is signed with Ed25519 and the signature is
checked before anything is unpacked, so a bundle that was tampered with, built
wrong, or served from the wrong place never reaches the live set.

Nothing here trusts the transport. GitHub Releases is where bundles happen to
come from today; the signature is what makes them safe to install.

The public key is pinned in this file and is empty until a release key exists.
While it is empty, every install is refused: an unsigned definition set is worse
than the small built-in one, because it looks authoritative.
"""

import base64
import hashlib
import io
import json
from datetime import datetime, timezone
import os
import shutil
import tarfile
import time
from pathlib import Path

from core.settings_manager import SettingsManager
from core.version import __version__

SCHEMA = 1
ENGINE_MIN = "2.1.0"
BAD_BUILD_DROP = 0.5  # refuse a bundle that loses more than half its entries
MANIFEST = "manifest.json"
SIGNATURE = "manifest.sig"
PAYLOADS = ("hashes.txt", "patterns.txt", "iocs.txt", "rules.yar")
MAX_BUNDLE_BYTES = 256 * 1024 * 1024

# Where a stock install looks for definitions when nobody passes --url. It is a
# rolling release asset that the daily workflow replaces, so a user never has to
# know a URL or set an environment variable to receive definitions.
DEFAULT_BUNDLE_URL = ("https://github.com/Mahm0udhazem/TBD/releases/download/"
                      "defs/defs.tbd")

# Pin the release public key here (base64, 32 bytes). Empty means: refuse.
PUBLIC_KEY_B64 = os.environ.get(
    "TBD_DEFS_PUBLIC_KEY",
    # The release key generated for this project. Only the public half lives in
    # the repository; the private half signs the daily bundle in CI and is never
    # here. A stock install can verify definitions without setting anything.
    "XFLyUgwE69jAKklCqyJB5dJbQKR2mH7Yct8GTIXKN+E=",
).strip()


class BundleError(Exception):
    """A bundle that must not be installed, with the reason a person can read."""


def defs_dir() -> Path:
    return SettingsManager.CONFIG_DIR / "defs"


def _current_link() -> Path:
    return defs_dir() / "current"


def _previous_link() -> Path:
    return defs_dir() / "previous"


def _now_stamp() -> str:
    return time.strftime("%Y%m%d-%H%M%S")


def public_key() -> bytes:
    if not PUBLIC_KEY_B64:
        raise BundleError(
            "No definition signing key is pinned in this build, so no bundle can "
            "be verified. Pin the release key in core/definitions.py "
            "(PUBLIC_KEY_B64) or set TBD_DEFS_PUBLIC_KEY."
        )
    try:
        return base64.b64decode(PUBLIC_KEY_B64)
    except Exception as exc:
        raise BundleError(f"The pinned public key is not valid base64: {exc}")


def verify_signature(manifest_bytes: bytes, signature: bytes) -> None:
    """Ed25519 over the manifest bytes. Fails closed when crypto is missing."""
    key = public_key()
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError:
        raise BundleError(
            "Verifying a signed bundle needs the 'cryptography' package. "
            "Install it (pip install cryptography) and try again."
        )
    try:
        Ed25519PublicKey.from_public_bytes(key).verify(signature, manifest_bytes)
    except InvalidSignature:
        raise BundleError("The bundle signature does not match its manifest.")
    except Exception as exc:
        raise BundleError(f"The bundle signature could not be checked: {exc}")


def _safe_members(archive: tarfile.TarFile):
    for member in archive.getmembers():
        name = member.name
        if name.startswith("/") or ".." in Path(name).parts:
            raise BundleError(f"The bundle contains an unsafe path: {name}")
        if not member.isfile():
            continue
        yield member


def read_bundle(path_or_bytes) -> dict:
    """Verify a bundle and return its manifest plus payload bytes."""
    if isinstance(path_or_bytes, (bytes, bytearray)):
        raw = bytes(path_or_bytes)
    else:
        raw = Path(path_or_bytes).read_bytes()
    if len(raw) > MAX_BUNDLE_BYTES:
        raise BundleError("The bundle is larger than the size cap.")

    try:
        archive = tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz")
    except Exception as exc:
        raise BundleError(f"The bundle is not a readable archive: {exc}")

    contents = {}
    with archive:
        for member in _safe_members(archive):
            handle = archive.extractfile(member)
            if handle is None:
                continue
            contents[Path(member.name).name] = handle.read()

    for required in (MANIFEST, SIGNATURE):
        if required not in contents:
            raise BundleError(f"The bundle has no {required}.")
    manifest_bytes = contents[MANIFEST]
    verify_signature(manifest_bytes, contents[SIGNATURE])

    try:
        manifest = json.loads(manifest_bytes.decode("utf-8"))
    except Exception as exc:
        raise BundleError(f"The manifest is not valid JSON: {exc}")
    if int(manifest.get("schema", 0)) != SCHEMA:
        raise BundleError(f"Bundle schema {manifest.get('schema')} is not {SCHEMA}.")
    engine_min = str(manifest.get("engine_min", "0"))
    if engine_min and engine_min > __version__:
        raise BundleError(
            f"This bundle needs TBD {engine_min} or newer; this build is {__version__}."
        )

    payload = contents.get("payload.bin")
    if payload is None:
        raise BundleError("The bundle has no payload.bin.")
    digest = hashlib.sha256(payload).hexdigest()
    if digest != manifest.get("payload_sha256"):
        raise BundleError("The bundle payload does not match the hash in its manifest.")

    payload_dir = {}
    with tarfile.open(fileobj=io.BytesIO(payload), mode="r:gz") as inner:
        for member in _safe_members(inner):
            handle = inner.extractfile(member)
            if handle is not None:
                payload_dir[Path(member.name).name] = handle.read()
    for name in PAYLOADS:
        if name not in payload_dir:
            raise BundleError(f"The bundle payload has no {name}.")

    return {"manifest": manifest, "files": payload_dir, "raw": raw}


def counts_from(files: dict) -> dict:
    def lines(name):
        text = files.get(name, b"").decode("utf-8", "replace")
        return [line for line in text.splitlines() if line.strip() and not line.startswith("#")]

    return {
        "hashes": len(lines("hashes.txt")),
        "patterns": len(lines("patterns.txt")),
        "iocs": len(lines("iocs.txt")),
        "rules": len(lines("rules.yar")),
    }


def current_counts() -> dict:
    link = _current_link()
    if not link.exists():
        return {}
    files = {}
    for name in PAYLOADS:
        path = link / name
        if path.exists():
            files[name] = path.read_bytes()
    return counts_from(files)


def install(path_or_bytes, force: bool = False) -> dict:
    """Verify, stage, check for a bad build, then swap `current` atomically."""
    bundle = read_bundle(path_or_bytes)
    manifest = bundle["manifest"]
    files = bundle["files"]
    new_counts = counts_from(files)
    old_counts = current_counts()

    if old_counts and not force:
        for name, old_value in old_counts.items():
            if not old_value:
                continue
            new_value = new_counts.get(name, 0)
            if new_value < old_value * (1 - BAD_BUILD_DROP):
                raise BundleError(
                    f"Refusing this bundle: {name} would drop from {old_value} to "
                    f"{new_value}. That looks like a bad build, not a smaller list. "
                    f"Use --force to install it anyway."
                )

    root = defs_dir()
    staging = root / f"staging-{_now_stamp()}"
    if staging.exists():
        shutil.rmtree(staging, ignore_errors=True)
    staging.mkdir(parents=True, exist_ok=True)
    for name, data in files.items():
        (staging / name).write_bytes(data)
    (staging / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")

    live = root / f"bundle-{manifest.get('version') or _now_stamp()}"
    if live.exists():
        shutil.rmtree(live, ignore_errors=True)
    os.replace(staging, live)

    previous_target = None
    if _current_link().exists():
        try:
            previous_target = Path(os.readlink(_current_link()))
        except OSError:
            previous_target = None
    if _previous_link().exists() or _previous_link().is_symlink():
        _previous_link().unlink()
    if previous_target is not None:
        os.symlink(previous_target, _previous_link())

    temp_link = root / "current.new"
    if temp_link.exists() or temp_link.is_symlink():
        temp_link.unlink()
    os.symlink(live, temp_link)
    os.replace(temp_link, _current_link())

    return {
        "installed": live.name,
        "version": manifest.get("version", ""),
        "counts": new_counts,
        "previous_counts": old_counts,
    }


def rollback() -> dict:
    if not _previous_link().exists():
        raise BundleError("There is no previous bundle to go back to.")
    target = Path(os.readlink(_previous_link()))
    if not target.exists():
        raise BundleError("The previous bundle is gone from disk.")
    temp_link = defs_dir() / "current.new"
    if temp_link.exists() or temp_link.is_symlink():
        temp_link.unlink()
    os.symlink(target, temp_link)
    os.replace(temp_link, _current_link())
    _previous_link().unlink()
    return {"rolled_back_to": target.name}


def seed_counts() -> dict:
    """What the set shipped in the repository holds."""
    try:
        data = json.loads((Path(__file__).resolve().parent.parent / "assets"
                           / "signatures.json").read_text(encoding="utf-8"))
        return {
            "hashes": len(data.get("hashes", [])),
            "patterns": len(data.get("patterns", [])),
            "iocs": 0,
            "rules": 0,
        }
    except Exception:
        return {"hashes": 0, "patterns": 0, "iocs": 0, "rules": 0}


def age_seconds() -> float:
    """How long ago the installed bundle was built. -1 when nothing is installed."""
    link = _current_link()
    try:
        manifest = json.loads((link / "manifest.json").read_text(encoding="utf-8"))
    except Exception:
        return -1
    stamp = str(manifest.get("built_at") or "")
    if not stamp:
        return -1
    try:
        built = datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except ValueError:
        return -1
    return max(0.0, (datetime.now(timezone.utc) - built).total_seconds())


def describe() -> dict:
    """One honest sentence's worth of state for a report or a screen.

    A machine with no network keeps whatever it last received, so "nothing
    downloaded yet" and "three days old" are different states and both are
    usable. Neither is an error; a scanner that stays quiet about which one it
    is in is the problem.
    """
    state = status()
    state.setdefault("key_pinned", bool(PUBLIC_KEY_B64))
    if state["installed"]:
        age = age_seconds()
        state["age_days"] = round(age / 86400, 1) if age >= 0 else -1
        state["source"] = "downloaded"
    else:
        state["counts"] = seed_counts()
        state["age_days"] = -1
        state["source"] = "seed"
    return state


def summary_line() -> str:
    """How the signature set in use should be described to a person."""
    state = describe()
    counts = state.get("counts") or {}
    if state.get("source") == "seed":
        return (f"Signatures: built-in seed set only ({counts.get('hashes', 0)} hash(es), "
                f"{counts.get('patterns', 0)} pattern(s)); no definitions downloaded yet.")
    version = state.get("version") or "unknown"
    age = state.get("age_days", -1)
    age_text = "built just now" if age == 0 else f"{age} day(s) old"
    line = (f"Signatures: bundle {version} ({age_text}), {counts.get('hashes', 0)} hash(es), "
            f"{counts.get('patterns', 0)} pattern(s), {counts.get('iocs', 0)} network IOC(s).")
    # The bundle carries its own explanation when it has no network indicators,
    # so nobody reads a zero as "nothing was known today".
    if not counts.get("iocs") and state.get("note"):
        line += f" {state['note']}"
    return line


def status() -> dict:
    link = _current_link()
    if not link.exists():
        return {"installed": False, "counts": {}, "version": "",
                "key_pinned": bool(PUBLIC_KEY_B64)}
    manifest = {}
    try:
        manifest = json.loads((link / "manifest.json").read_text(encoding="utf-8"))
    except Exception:
        manifest = {}
    return {
        "installed": True,
        "path": str(link),
        "version": manifest.get("version", ""),
        "built_at": manifest.get("built_at", ""),
        "counts": current_counts(),
        "previous": _previous_link().exists(),
        "key_pinned": bool(PUBLIC_KEY_B64),
        "note": str(manifest.get("note", "") or ""),
    }
