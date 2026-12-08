"""Tests for text, settings migration and the brute-force guard."""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.i18n import LANGUAGES, STRINGS, I18n, missing_keys  # noqa: E402
from core.intrusion import BruteForceGuard, is_private, parse_failure  # noqa: E402
from core.settings_manager import DEFAULT_SETTINGS, SCHEMA, SettingsManager  # noqa: E402


# ------------------------------------------------------------------ text ---

def test_every_language_has_every_key():
    for language in LANGUAGES:
        assert missing_keys(language) == [], f"{language} is missing keys"


def test_no_empty_strings():
    for language, table in STRINGS.items():
        empty = [key for key, value in table.items() if not str(value).strip()]
        assert empty == [], f"{language} has empty values: {empty}"


def test_arabic_is_actually_arabic():
    arabic = STRINGS["ar"]
    for key in ("nav_monitor", "state_protected", "fw_title", "q_title"):
        assert any("\u0600" <= char <= "\u06ff" for char in arabic[key]), key


def test_rtl_flag_and_fallback():
    I18n.set_language("ar")
    assert I18n.is_rtl()
    assert I18n.t("nav_monitor") == STRINGS["ar"]["nav_monitor"]
    I18n.set_language("en")
    assert not I18n.is_rtl()
    assert I18n.t("does_not_exist", "fallback") == "fallback"
    I18n.set_language("klingon")
    assert I18n.get_language() == "en"


# -------------------------------------------------------------- settings ---

def test_old_theme_names_migrate():
    merged = SettingsManager._merge({"theme": "Dark", "language": "ar"})
    assert merged["theme"] == "dark"
    assert merged["language"] == "ar"
    assert merged["schema"] == SCHEMA


def test_unknown_values_fall_back():
    merged = SettingsManager._merge({"theme": "neon", "sensitivity": "extreme"})
    assert merged["theme"] == "dark"
    assert merged["sensitivity"] == "Normal"


def test_nested_defaults_are_filled():
    merged = SettingsManager._merge({"brute_force": {"threshold": 9}})
    assert merged["brute_force"]["threshold"] == 9
    assert merged["brute_force"]["ban_minutes"] == DEFAULT_SETTINGS["brute_force"]["ban_minutes"]
    assert merged["canary_locations"]["desktop"] is True


def test_unknown_keys_survive_a_round_trip():
    merged = SettingsManager._merge({"future_option": 7})
    assert merged["future_option"] == 7


# ---------------------------------------------------------- brute force ---

def test_parse_failure_reads_sshd_lines():
    assert parse_failure(
        "Jan  2 10:00:01 host sshd[123]: Failed password for root from 45.9.1.2 port 5555 ssh2"
    ) == "45.9.1.2"
    assert parse_failure(
        "Jan  2 10:00:01 host sshd[123]: Invalid user admin from 103.84.238.7 port 1 ssh2"
    ) == "103.84.238.7"
    assert parse_failure("Jan  2 10:00:01 host systemd[1]: Started Session 3.") == ""


def test_private_ranges_are_never_banned():
    for address in ("127.0.0.1", "10.1.2.3", "192.168.1.5", "172.16.0.9",
                    "172.31.255.1", "169.254.1.1"):
        assert is_private(address), address
    for address in ("8.8.8.8", "45.9.1.2", "172.32.0.1"):
        assert not is_private(address), address


class FakeFirewall:
    def __init__(self, address_rules=True):
        self.added = []
        self.address_rules = address_rules

    def capabilities(self):
        return {"address_rules": self.address_rules}

    def add_rule(self, action, direction, **kwargs):
        self.added.append((action, direction, kwargs))
        return True, "ok", []

    def delete_rule(self, ident):
        return True, "ok", []


def test_ban_after_threshold():
    firewall = FakeFirewall()
    guard = BruteForceGuard(firewall, threshold=3, window_minutes=10, ban_minutes=60)
    for _ in range(3):
        guard._record("45.9.1.2")
    assert len(firewall.added) == 1
    assert firewall.added[0][2]["address"] == "45.9.1.2"
    snapshot = guard.snapshot()
    assert snapshot["bans"][0]["ip"] == "45.9.1.2"
    assert snapshot["bans"][0]["count"] == 3


def test_below_threshold_does_not_ban():
    firewall = FakeFirewall()
    guard = BruteForceGuard(firewall, threshold=5)
    guard._record("45.9.1.2")
    guard._record("45.9.1.2")
    assert firewall.added == []
    assert guard.snapshot()["bans"] == []


def test_private_address_is_ignored():
    firewall = FakeFirewall()
    guard = BruteForceGuard(firewall, threshold=2)
    for _ in range(5):
        guard._record("192.168.0.10")
    assert firewall.added == []


def test_no_backend_means_no_ban():
    firewall = FakeFirewall(address_rules=False)
    guard = BruteForceGuard(firewall, threshold=2)
    for _ in range(3):
        guard._record("45.9.1.2")
    assert firewall.added == []
    assert guard.snapshot()["bans"] == []


def test_the_same_address_is_only_banned_once():
    firewall = FakeFirewall()
    guard = BruteForceGuard(firewall, threshold=2)
    for _ in range(6):
        guard._record("45.9.1.2")
    assert len(firewall.added) == 1
