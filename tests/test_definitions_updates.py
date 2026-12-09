"""Definitions arrive on their own, and an offline machine says what it has."""

import hashlib

import pytest

import scripts.make_defs_bundle as maker
from core import definitions, diagnostics
from core.engines import EngineHost
from core.settings_manager import SettingsManager
from core.updater import DefinitionsUpdater


@pytest.fixture()
def config(tmp_path, monkeypatch):
    monkeypatch.setattr(SettingsManager, "CONFIG_DIR", tmp_path / "config")
    key_path = tmp_path / "key.pem"
    public_b64 = maker.generate_key(key_path)
    monkeypatch.setattr(definitions, "PUBLIC_KEY_B64", public_b64)
    return key_path


def _bundle(key_path, version="2026.12.09", sample: bytes = b"payload\n") -> bytes:
    digest = hashlib.sha256(sample).hexdigest()
    return maker.build((digest + "\n").encode(), b"", b"", b"", key_path, version)


def test_without_a_bundle_the_scan_says_it_is_on_the_seed_set(config):
    state = definitions.describe()
    assert state["source"] == "seed"
    line = definitions.summary_line()
    assert "built-in seed set" in line
    assert "no definitions downloaded yet" in line


def test_with_a_bundle_the_line_names_the_version(config):
    definitions.install(_bundle(config))
    state = definitions.describe()
    assert state["source"] == "downloaded"
    assert state["version"] == "2026.12.09"
    assert "bundle 2026.12.09" in definitions.summary_line()


def test_the_updater_installs_a_new_bundle(config):
    updater = DefinitionsUpdater(fetch=lambda: _bundle(config, "2026.12.10"))
    state = updater.run_once()
    assert state["last_result"] == "installed"
    assert definitions.status()["version"] == "2026.12.10"


def test_the_updater_says_nothing_changed(config):
    definitions.install(_bundle(config, "2026.12.10"))
    updater = DefinitionsUpdater(fetch=lambda: _bundle(config, "2026.12.10"))
    assert updater.run_once()["last_result"] == "current"


def test_offline_is_a_supported_state_not_an_error(config):
    definitions.install(_bundle(config, "2026.12.09"))

    def offline():
        raise OSError("Network is unreachable")

    state = DefinitionsUpdater(fetch=offline).run_once()
    assert state["last_result"] == "offline"
    assert "no network" in state["last_error"]
    # The bundle it already had is still there and still what scans use.
    assert definitions.status()["version"] == "2026.12.09"
    assert definitions.describe()["source"] == "downloaded"


def test_a_bundle_signed_by_the_wrong_key_is_refused(config, tmp_path):
    other_key = tmp_path / "other.pem"
    maker.generate_key(other_key)
    state = DefinitionsUpdater(fetch=lambda: _bundle(other_key)).run_once()
    assert state["last_result"] == "refused"
    assert definitions.status()["installed"] is False


def test_doctor_reports_the_definitions_in_use(config):
    checks = {item["check"]: item for item in diagnostics.run_checks({})}
    assert "definitions" in checks
    assert checks["definitions"]["status"] == "warn"
    assert "built-in set" in checks["definitions"]["detail"]


def test_an_engine_host_owns_an_updater_without_starting_it(config):
    host = EngineHost(config={})
    assert isinstance(host.updater, DefinitionsUpdater)
    assert host.updater.is_running is False
