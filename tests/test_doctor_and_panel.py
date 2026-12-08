"""Checks for the diagnostics command and the panel's own guard rails."""

import json
import subprocess
import sys
from pathlib import Path

from core import cli
from core.intrusion import parse_security_text
from core.panel import client_allowed, token_matches

ROOT = Path(__file__).resolve().parent.parent


def test_security_event_text_is_parsed():
    text = """
Event[0]:
  Log Name: Security
  Source: Microsoft-Windows-Security-Auditing
  Date: 2026-12-08T21:00:00.000
  Event ID: 4625
  Source Network Address: 203.0.113.9

Event[1]:
  Log Name: Security
  Date: 2026-12-08T21:00:05.000
  Event ID: 4625
  Source Network Address: 198.51.100.4

Event[2]:
  Log Name: Security
  Date: 2026-12-08T21:00:09.000
  Event ID: 4625
  Source Network Address: -
"""
    assert parse_security_text(text) == [
        ("2026-12-08T21:00:00.000", "203.0.113.9"),
        ("2026-12-08T21:00:05.000", "198.51.100.4"),
    ]


def test_security_event_parser_ignores_junk():
    assert parse_security_text("") == []
    assert parse_security_text("Source Network Address: not-an-address") == []


def test_token_matches_only_the_two_served_paths():
    assert token_matches("/abc123", "abc123")
    assert token_matches("/abc123/api", "abc123")
    assert not token_matches("/abc124", "abc123")
    assert not token_matches("/abc123/other", "abc123")
    assert not token_matches("/", "abc123")


def test_panel_refuses_addresses_from_outside_the_network():
    assert client_allowed("127.0.0.1")
    assert client_allowed("192.168.1.20")
    assert client_allowed("10.0.0.5")
    assert client_allowed("::1")
    assert client_allowed("::ffff:192.168.1.20")
    assert not client_allowed("203.0.113.9")
    assert not client_allowed("8.8.8.8")
    assert not client_allowed("")


def test_doctor_reports_checks_and_exit_code(capsys):
    code = cli.main(["doctor", "--json"])
    payload = json.loads(capsys.readouterr().out)
    assert payload["version"]
    names = [item["check"] for item in payload["checks"]]
    for expected in ("python", "firewall", "privileges", "auth log",
                     "quarantine", "settings", "panel port", "disk"):
        assert expected in names
    assert payload["ok"] == (code == 0)
    assert all(item["status"] in ("pass", "warn", "info", "fail")
               for item in payload["checks"])


def test_doctor_text_output_lists_each_check(capsys):
    cli.main(["doctor"])
    out = capsys.readouterr().out
    assert "doctor" in out
    assert "python" in out
    assert "blocking problem" in out or "Nothing blocking" in out


def test_headless_entry_point_accepts_doctor():
    result = subprocess.run([sys.executable, "TBD.py", "doctor", "--json"],
                            cwd=str(ROOT), capture_output=True, text=True)
    payload = json.loads(result.stdout)
    assert "checks" in payload
    assert "no display found" not in result.stdout
