"""A bundle the build script produces must actually be signed and installable."""

import base64
import io
import tarfile

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

import scripts.make_defs_bundle as maker


def _members(blob: bytes) -> dict:
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as archive:
        return {name: archive.extractfile(name).read() for name in archive.getnames()}


def test_a_bundle_with_only_hashes_builds_and_verifies(tmp_path):
    key_path = tmp_path / "key.pem"
    public_b64 = maker.generate_key(key_path)
    hashes = ("a" * 64 + "\n").encode()

    blob = maker.build(hashes, b"", b"", b"", key_path, "2026.12.09")
    outer = _members(blob)
    manifest = outer["manifest.json"]
    signature = outer["manifest.sig"]

    # The bug this guards: the script called the signing method on the class,
    # which returned None on this cryptography version, so no bundle could be
    # built at all.
    assert signature, "the bundle came back unsigned"
    Ed25519PublicKey.from_public_bytes(base64.b64decode(public_b64)).verify(
        signature, manifest
    )


def test_the_payload_carries_the_hashes_it_was_given(tmp_path):
    key_path = tmp_path / "key.pem"
    maker.generate_key(key_path)
    hashes = ("b" * 64 + "\n" + "# a comment\n" + "c" * 64 + "\n").encode()
    blob = maker.build(hashes, b"", b"", b"", key_path, "2026.12.09")
    inner = _members(_members(blob)["payload.bin"])
    assert inner["hashes.txt"] == hashes
    assert inner["patterns.txt"] == b""
