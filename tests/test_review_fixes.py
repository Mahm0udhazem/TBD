"""Regression tests for the review pass: bounded reads, verified restores."""

import json
from pathlib import Path

import pytest

from core import quarantine as quarantine_module
from core.firewall import Runner
from core.heuristic_scanner import HeuristicScanner
from core.quarantine import QuarantineManager


@pytest.fixture
def vault(tmp_path, monkeypatch):
    root = tmp_path / "vault"
    monkeypatch.setattr(QuarantineManager, "VAULT_DIR", root)
    monkeypatch.setattr(QuarantineManager, "METADATA_FILE", root / "quarantine_manifest.json")
    monkeypatch.setattr(QuarantineManager, "KEY_FILE", root / "vault.key")
    monkeypatch.setattr(quarantine_module, "tbd_core", None)
    return tmp_path


def test_scan_refuses_a_symbolic_link(tmp_path):
    target = tmp_path / "real.bin"
    target.write_bytes(b"MZ" + b"\x00" * 32)
    link = tmp_path / "link.bin"
    link.symlink_to(target)
    result = HeuristicScanner.scan_file(str(link))
    assert "symbolic link" in result["error"]


def test_scan_refuses_a_directory(tmp_path):
    result = HeuristicScanner.scan_file(str(tmp_path))
    assert result["error"] == "Not a regular file."


def test_scan_samples_a_large_file_instead_of_reading_it_all(tmp_path):
    target = tmp_path / "big.bin"
    target.write_bytes(b"MZ" + b"A" * 4096)
    result = HeuristicScanner.scan_file(str(target), max_bytes=512)
    assert result["sampled"] is True
    assert result["scanned_bytes"] == 512
    assert result["filesize_bytes"] == 4098
    assert result["sha256"] == ""
    assert len(result["sample_sha256"]) == 64


def test_quarantine_then_restore_round_trip(vault):
    original = vault / "sample.txt"
    payload = b"important data" * 64
    original.write_bytes(payload)
    ok, message = QuarantineManager.quarantine_file(str(original), "Test")
    assert ok, message
    assert not original.exists()
    entries = list(QuarantineManager._read_manifest().values())
    assert len(entries) == 1
    ok, message = QuarantineManager.restore_file(entries[0]["id"])
    assert ok, message
    assert original.read_bytes() == payload
    assert QuarantineManager._read_manifest() == {}


def test_restore_refuses_a_damaged_vault_copy(vault):
    original = vault / "sample.bin"
    original.write_bytes(b"payload" * 100)
    ok, _message = QuarantineManager.quarantine_file(str(original), "Test")
    assert ok
    entry = list(QuarantineManager._read_manifest().values())[0]
    stored = Path(entry["vault_file"])
    damaged = bytearray(stored.read_bytes())
    damaged[0] ^= 0xFF
    stored.write_bytes(bytes(damaged))

    ok, message = QuarantineManager.restore_file(entry["id"])
    assert not ok
    assert "does not match" in message
    assert not original.exists()
    assert list(QuarantineManager._read_manifest().values())


def test_manifest_write_leaves_no_temp_file(vault):
    QuarantineManager._write_manifest({"a": 1})
    assert json.loads(QuarantineManager.METADATA_FILE.read_text()) == {"a": 1}
    leftovers = list(vault.rglob("*.tmp"))
    assert leftovers == []


def test_corrupt_manifest_is_preserved_not_overwritten(vault):
    QuarantineManager._ensure_vault()
    QuarantineManager.METADATA_FILE.write_text("{not json")
    assert QuarantineManager._read_manifest() == {}
    kept = list(vault.rglob("quarantine_manifest.json.corrupt-*"))
    assert kept, "the damaged index should be kept for inspection"
    assert kept[0].read_text() == "{not json"


def test_command_history_is_bounded():
    runner = Runner(dry_run=True)
    for _ in range(600):
        runner.run(["true"])
    assert len(runner.history) <= 500
