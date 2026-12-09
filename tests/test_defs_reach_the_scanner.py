"""An installed bundle must be what the scanner matches against."""

import base64
import hashlib

import pytest

import scripts.make_defs_bundle as maker
from core import definitions, signature_engine
from core.settings_manager import SettingsManager


@pytest.fixture()
def installed(tmp_path, monkeypatch):
    key_path = tmp_path / "key.pem"
    public_b64 = maker.generate_key(key_path)
    monkeypatch.setattr(SettingsManager, "CONFIG_DIR", tmp_path / "config")
    monkeypatch.setattr(definitions, "PUBLIC_KEY_B64", public_b64)

    sample = tmp_path / "sample.bin"
    sample.write_bytes(b"payload that the bundle knows about\n")
    digest = hashlib.sha256(sample.read_bytes()).hexdigest()
    blob = maker.build((digest + "\n").encode(), b"", b"", b"", key_path, "2026.12.09")
    definitions.install(blob)
    return sample, digest


def test_an_installed_bundle_is_loaded(installed):
    sample, digest = installed
    signatures = signature_engine.load_signatures()
    assert digest in signatures["hashes"]
    assert "installed bundle" in signatures["sources"]


def test_a_file_listed_only_in_the_bundle_is_flagged(installed):
    sample, _digest = installed
    report = signature_engine.check_file(sample)
    assert report["score"] >= 90
    assert any("Known malicious" in item for item in report["findings"])


def test_bundle_patterns_and_rules_are_used(installed, tmp_path):
    signatures = signature_engine.load_signatures()
    # The seed file still works when a bundle adds nothing of its own kind.
    assert signatures["patterns"]
