"""A bundle that is unsigned, tampered with or a bad build must never install."""

import base64
import hashlib
import io
import json
import tarfile
import time

import pytest

from core import definitions
from core.definitions import BundleError


def _tar(entries: dict) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        for name, data in entries.items():
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


@pytest.fixture
def keypair(monkeypatch, tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes_raw()
    monkeypatch.setattr(definitions, "PUBLIC_KEY_B64", base64.b64encode(public).decode())
    monkeypatch.setattr(definitions.SettingsManager, "CONFIG_DIR", tmp_path / "config")
    return key


def make_bundle(key, hashes=20, patterns=5, tamper=False, version="2026.12.08"):
    payload = _tar({
        "hashes.txt": ("\n".join(f"{'a' * 63}{i}" for i in range(hashes)) + "\n").encode(),
        "patterns.txt": ("\n".join(f"pattern-{i}" for i in range(patterns)) + "\n").encode(),
        "iocs.txt": b"1.2.3.4\n",
        "rules.yar": b"rule a { condition: true }\n",
    })
    manifest = {
        "schema": definitions.SCHEMA,
        "version": version,
        "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "engine_min": definitions.ENGINE_MIN,
        "payload_sha256": hashlib.sha256(payload).hexdigest(),
    }
    manifest_bytes = json.dumps(manifest, sort_keys=True).encode()
    signature = key.sign(manifest_bytes)
    if tamper:
        payload = payload[:-10] + b"tampered!!"
    return _tar({
        "manifest.json": manifest_bytes,
        "manifest.sig": signature,
        "payload.bin": payload,
    })


def test_install_then_rollback(keypair):
    first = definitions.install(make_bundle(keypair, hashes=20))
    assert first["counts"]["hashes"] == 20
    assert definitions.status()["installed"] is True

    second = definitions.install(make_bundle(keypair, hashes=19, version="2026.12.09"))
    assert second["counts"]["hashes"] == 19

    result = definitions.rollback()
    assert result["rolled_back_to"]
    assert definitions.current_counts()["hashes"] == 20


def test_tampered_payload_is_refused(keypair):
    definitions.install(make_bundle(keypair, hashes=10))
    with pytest.raises(BundleError) as excinfo:
        definitions.install(make_bundle(keypair, hashes=10, tamper=True))
    assert "payload" in str(excinfo.value)
    assert definitions.current_counts()["hashes"] == 10


def test_wrong_signature_is_refused(keypair):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    other = Ed25519PrivateKey.generate()
    with pytest.raises(BundleError) as excinfo:
        definitions.install(make_bundle(other, hashes=5))
    assert "signature" in str(excinfo.value)


def test_bad_build_guard_refuses_a_halved_bundle(keypair):
    definitions.install(make_bundle(keypair, hashes=40))
    with pytest.raises(BundleError) as excinfo:
        definitions.install(make_bundle(keypair, hashes=5))
    assert "Refusing this bundle" in str(excinfo.value)
    assert definitions.current_counts()["hashes"] == 40


def test_force_installs_anyway(keypair):
    definitions.install(make_bundle(keypair, hashes=40))
    result = definitions.install(make_bundle(keypair, hashes=5), force=True)
    assert result["counts"]["hashes"] == 5


def test_no_pinned_key_means_no_install(monkeypatch, tmp_path):
    monkeypatch.setattr(definitions, "PUBLIC_KEY_B64", "")
    monkeypatch.setattr(definitions.SettingsManager, "CONFIG_DIR", tmp_path / "config")
    with pytest.raises(BundleError) as excinfo:
        definitions.public_key()
    assert "signing key" in str(excinfo.value)


def test_unsafe_paths_are_refused(keypair):
    evil = _tar({"../../etc/passwd": b"x", "manifest.json": b"{}"})
    with pytest.raises(BundleError) as excinfo:
        definitions.read_bundle(evil)
    assert "unsafe" in str(excinfo.value) or "signature" in str(excinfo.value)
