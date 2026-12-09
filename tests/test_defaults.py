"""A fresh install has to be protected without anyone opening Settings.

The rule these tests encode: protective things that cannot hurt normal use are
on; anything that acts on the user's files, processes or network on a guess is
off until they ask.
"""

import pytest

from core.i18n import LANGUAGES, STRINGS, missing_keys
from core.settings_manager import DEFAULT_SETTINGS, SettingsManager


@pytest.fixture()
def fresh(tmp_path, monkeypatch):
    """A SettingsManager with no settings file, i.e. what a new install sees."""
    monkeypatch.setattr(SettingsManager, "CONFIG_DIR", tmp_path / "TBD")
    monkeypatch.setattr(SettingsManager, "CONFIG_FILE", tmp_path / "TBD" / "settings.json")
    return SettingsManager()


def test_fresh_install_turns_protection_on(fresh):
    settings = fresh.settings
    # Detection, the guard and the rule set are on out of the box.
    assert settings["use_signatures"] is True
    assert settings["use_ml_model"] is False
    assert settings["auto_start"] is True
    assert settings["brute_force"]["enabled"] is True
    assert settings["feeds"]["enabled"] is True
    assert settings["lightweight"] is False
    # The real-time guard watches every canary location, Downloads included.
    assert settings["canary_locations"] == {
        "desktop": True, "documents": True, "downloads": True, "pictures": True,
    }
    assert settings["sensitivity"] == "Normal"


def test_fresh_install_never_acts_on_a_guess(fresh):
    settings = fresh.settings
    # Nothing ends a process, writes a firewall rule or quarantines on a
    # heuristic: only a hash match or a named family rule may do that.
    assert settings["auto_kill"] is False
    assert settings["per_process_firewall"] is False
    # Nothing opens a port, exposes the host or contacts a stranger.
    assert settings["panel"]["enabled"] is False
    assert settings["mobile"]["enabled"] is False
    assert settings["mobile"]["remote_enabled"] is False
    assert settings["telegram"]["enabled"] is False
    assert settings["vpn"]["killswitch_on_connect"] is False
    assert settings["vpn"]["ip_check_url"] == ""


def test_defaults_survive_a_round_trip(fresh):
    assert fresh.settings == DEFAULT_SETTINGS
    fresh.save_settings()
    assert SettingsManager().settings == DEFAULT_SETTINGS


def test_onboarding_says_what_is_on():
    for language in LANGUAGES:
        strings = STRINGS[language]
        assert strings["ob_protection_title"].strip()
        text = strings["ob_protection"].lower()
        assert text.strip()
        # The sentence has to name the two halves: what is on, and what is not.
        # The model is off by default now, so it has to say that rather than
        # list it among the protection a new install gets.
        assert "model" in text or "النموذج" in text or "موديل" in text
        assert "off until" in text or "متوقفة حتى" in text
    assert missing_keys() == []
