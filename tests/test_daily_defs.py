"""The daily bundle builder: it must sign, and it must refuse to publish junk."""

import base64

import pytest

import scripts.build_daily_defs as daily
import scripts.make_defs_bundle as maker
from core import definitions


def test_a_stock_install_has_a_key_pinned():
    # Without this every install refuses every bundle, which is what a user
    # would experience as "definitions never arrive".
    assert definitions.PUBLIC_KEY_B64
    assert definitions.status()["key_pinned"] is True
    assert definitions.DEFAULT_BUNDLE_URL.startswith("https://")


def test_the_builder_refuses_without_the_release_key(monkeypatch, tmp_path):
    monkeypatch.delenv("TBD_DEFS_PRIVATE_KEY", raising=False)
    with pytest.raises(SystemExit) as error:
        daily.private_key_path()
    assert "cannot be signed" in str(error.value)


def test_the_builder_refuses_without_feed_access(monkeypatch, tmp_path):
    monkeypatch.delenv("TBD_ABUSE_KEY", raising=False)
    assert daily.main(["--out", str(tmp_path / "defs.tbd")]) == 1


def test_a_built_bundle_verifies_against_the_pinned_key(tmp_path, monkeypatch):
    key_path = tmp_path / "key.pem"
    public_b64 = maker.generate_key(key_path)
    monkeypatch.setattr(definitions, "PUBLIC_KEY_B64", public_b64)

    out = tmp_path / "defs.tbd"
    result = daily.build(
        ["a" * 64, "b" * 64],
        daily.repository_patterns(),
        ["203.0.113.9"],
        b'rule demo { strings: $a = "x" condition: $a }\n',
        key_path,
        "2026.12.09",
        out,
    )
    assert result["hashes"] == 2
    bundle = definitions.read_bundle(out.read_bytes())  # verifies the signature
    counts = definitions.counts_from(bundle["files"])
    assert counts["hashes"] == 2
    assert counts["iocs"] == 1
    assert counts["rules"] == 1


def test_the_release_key_can_arrive_base64_encoded(tmp_path, monkeypatch):
    key_path = tmp_path / "key.pem"
    maker.generate_key(key_path)
    monkeypatch.setenv("TBD_DEFS_PRIVATE_KEY",
                       base64.b64encode(key_path.read_bytes()).decode())
    written = daily.private_key_path()
    assert "BEGIN PRIVATE KEY" in written.read_text()
