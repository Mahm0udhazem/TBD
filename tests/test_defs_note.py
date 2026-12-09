"""A bundle with no network indicators has to say so, not read as a quiet zero."""

import io
import json
import tarfile

import scripts.make_defs_bundle as maker
from core import definitions


def _manifest(blob: bytes) -> dict:
    with tarfile.open(fileobj=io.BytesIO(blob), mode="r:gz") as archive:
        return json.loads(archive.extractfile("manifest.json").read())


def test_a_bundle_built_without_iocs_carries_the_reason(tmp_path):
    key_path = tmp_path / "key.pem"
    maker.generate_key(key_path)
    note = "No network indicators in this bundle: the blocklist needs a key."
    blob = maker.build(("a" * 64 + "\n").encode(), b"", b"", b"", key_path,
                       "2026.12.09", note)
    manifest = _manifest(blob)
    assert manifest["counts"]["iocs"] == 0
    assert manifest["note"] == note


def test_a_bundle_with_iocs_carries_no_excuse(tmp_path):
    key_path = tmp_path / "key.pem"
    maker.generate_key(key_path)
    blob = maker.build(b"", b"", b"1.2.3.4\n", b"", key_path, "2026.12.09")
    manifest = _manifest(blob)
    assert manifest["counts"]["iocs"] == 1
    assert "note" not in manifest


def test_the_scan_line_repeats_the_reason(monkeypatch):
    # A zero in the IOC column is the one number a reader could take as "there
    # was nothing to block today", so the bundle's own explanation rides along.
    monkeypatch.setattr(definitions, "describe", lambda: {
        "installed": True, "version": "2026.12.09", "age_days": 0.0,
        "source": "downloaded", "note": "No network indicators in this bundle.",
        "counts": {"hashes": 100, "patterns": 10, "iocs": 0, "rules": 40},
    })
    line = definitions.summary_line()
    assert "0 network IOC(s)" in line
    assert "No network indicators in this bundle." in line


def test_the_scan_line_stays_quiet_when_iocs_arrived(monkeypatch):
    monkeypatch.setattr(definitions, "describe", lambda: {
        "installed": True, "version": "2026.12.09", "age_days": 0.0,
        "source": "downloaded", "note": "stale note that should not print",
        "counts": {"hashes": 100, "patterns": 10, "iocs": 12, "rules": 40},
    })
    line = definitions.summary_line()
    assert "12 network IOC(s)" in line
    assert "stale note" not in line
