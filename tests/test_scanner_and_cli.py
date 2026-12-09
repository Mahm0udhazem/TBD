"""Tests for the scanner, the signature layer, the blocklist cache and the CLI."""

import io
import os
import sys
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.feeds import Feeds, parse_feed  # noqa: E402
from core.heuristic_scanner import HeuristicScanner  # noqa: E402
from core.signature_engine import check_bytes  # noqa: E402


# ---------------------------------------------------------------- scanner ---

def test_entropy_of_a_flat_buffer_is_zero():
    assert HeuristicScanner.calculate_entropy(b"\x00" * 4096) == 0.0
    assert HeuristicScanner.calculate_entropy(b"") == 0.0


def test_entropy_of_a_spread_buffer_is_high():
    data = bytes(range(256)) * 64
    assert HeuristicScanner.calculate_entropy(data) > 7.5


def test_clean_text_is_clean():
    report = HeuristicScanner.scan_bytes(b"hello world\n" * 40, "note.txt")
    assert report["verdict"] == "CLEAN"
    assert report["is_pe"] is False
    assert report["findings"] == []


def test_ransom_note_phrase_is_flagged():
    report = HeuristicScanner.scan_bytes(
        b"Your personal files are encrypted. Send bitcoin to the .onion address.",
        "README.txt",
    )
    # Two ransom phrases cap the strings family at 30: on its own that is
    # worth looking at, not a conviction.
    assert report["risk_score"] >= 30
    assert any("Ransom note" in item for item in report["findings"])
    assert report["verdict"] in ("SUSPICIOUS", "MALICIOUS")


def test_script_pattern_is_flagged():
    report = HeuristicScanner.scan_bytes(
        b"powershell -w hidden -enc AAAA; Invoke-Expression $x", "run.ps1"
    )
    assert any("Script invocation" in item for item in report["findings"])


def test_scan_file_reports_a_missing_target():
    report = HeuristicScanner.scan_file("/definitely/not/here.bin")
    assert "error" in report


def test_hash_is_stable():
    first = HeuristicScanner.scan_bytes(b"same bytes", "a.bin")["sha256"]
    second = HeuristicScanner.scan_bytes(b"same bytes", "b.bin")["sha256"]
    assert first == second


# -------------------------------------------------------------- signatures ---

def test_signature_pattern_match():
    signatures = {"hashes": [], "patterns": ["certutil -urlcache"], "rules": ""}
    result = check_bytes(b"cmd /c certutil -urlcache -f http://x y", signatures)
    assert result["score"] == 20
    assert result["kinds"]["pattern"] == 1
    assert result["findings"]


def test_signature_hash_match():
    import hashlib

    payload = b"known bad"
    digest = hashlib.sha256(payload).hexdigest()
    result = check_bytes(payload, {"hashes": [digest], "patterns": [], "rules": ""})
    assert result["score"] >= 90


def test_clean_buffer_scores_zero():
    result = check_bytes(b"ordinary text", {"hashes": [], "patterns": ["nope"], "rules": ""})
    assert result["score"] == 0
    assert result["findings"] == []


# ------------------------------------------------------------------ feeds ---

def test_feed_parser_drops_noise():
    text = "\n".join([
        "# comment",
        "// another comment",
        "",
        "45.9.1.2",
        "10.0.0.0/8",
        "evil.example.com",
        "not a domain at all !!",
        "a" * 300,
    ])
    entries = parse_feed(text)
    assert "45.9.1.2" in entries
    assert "10.0.0.0/8" in entries
    assert "evil.example.com" in entries
    assert len(entries) == 3


def test_cache_round_trip_and_lookup(tmp_path):
    feeds = Feeds(directory=tmp_path)
    ok, _message = feeds._write({"45.9.1.2", "185.220.101.0/24"}, ["https://example.invalid/list"])
    assert ok
    reloaded = Feeds(directory=tmp_path)
    assert reloaded.status()["count"] == 2
    assert reloaded.contains("45.9.1.2")
    assert reloaded.contains("185.220.101.9")
    assert not reloaded.contains("8.8.8.8")
    assert not reloaded.contains("")


def test_sync_refuses_a_non_http_source(tmp_path):
    ok, message, count = Feeds(directory=tmp_path).sync(["file:///etc/passwd"])
    assert not ok
    assert count == 0
    assert "No source URL" in message


# -------------------------------------------------------------------- cli ---

def test_cli_status_runs():
    from core.cli import main

    buffer = io.StringIO()
    with redirect_stdout(buffer):
        code = main(["status"])
    assert code == 0
    assert "TBD" in buffer.getvalue()


def test_cli_firewall_dry_run_prints_a_command(monkeypatch):
    from core.cli import main

    monkeypatch.setenv("TBD_FIREWALL_BACKEND", "iptables")
    buffer = io.StringIO()
    with redirect_stdout(buffer):
        code = main(["firewall", "add", "--direction", "in", "--port", "22",
                     "--address", "45.9.1.2", "--dry-run"])
    output = buffer.getvalue()
    assert code == 0
    assert "iptables -A TBD-IN" in output


def test_cli_service_unit_mentions_run():
    from core.cli import main

    buffer = io.StringIO()
    with redirect_stdout(buffer):
        main(["service", "print"])
    assert "ExecStart=" in buffer.getvalue()
    assert " run " in buffer.getvalue()


def test_entry_point_routes_commands_without_qt():
    import TBD

    assert TBD.wants_cli(["status"])
    assert TBD.wants_cli(["firewall", "status"])
    assert TBD.wants_cli(["--cli", "scan", "x"])
    assert not TBD.wants_cli([])
    assert TBD.wants_cli(["--help"])
    assert TBD.wants_cli(["--version"])


def test_version_flag_reaches_the_headless_parser():
    import pytest

    import TBD
    from core.version import __version__

    buffer = io.StringIO()
    with redirect_stdout(buffer), pytest.raises(SystemExit) as exit_info:
        TBD.main(["--version"])
    assert exit_info.value.code == 0
    assert __version__ in buffer.getvalue()


def test_cli_flag_still_forces_headless_for_help():
    import pytest

    import TBD

    buffer = io.StringIO()
    with redirect_stdout(buffer), pytest.raises(SystemExit) as exit_info:
        TBD.main(["--cli", "--help"])
    assert exit_info.value.code == 0
    assert "usage" in buffer.getvalue().lower()


# ------------------------------------------------------------------ panel ---

def test_panel_requires_its_token():
    import json
    import threading
    import urllib.error
    import urllib.request

    from core.panel import Panel

    panel = Panel(state_provider=lambda: {"version": "2.1.0", "status_text": "Protected"},
                  port=8899)
    ok, _message, url = panel.start()
    assert ok
    try:
        with urllib.request.urlopen(url + "api", timeout=5) as response:
            body = json.loads(response.read().decode("utf-8"))
        assert body["version"] == "2.1.0"
        import pytest

        with pytest.raises(urllib.error.HTTPError):
            urllib.request.urlopen("http://127.0.0.1:8899/wrong-token/", timeout=5)
    finally:
        panel.stop()


# ------------------------------------- signature defaults and stated reasons ---

def test_signatures_are_on_by_default():
    """A default scan has to consult the hashes the build ships."""
    from core.settings_manager import DEFAULT_SETTINGS

    assert DEFAULT_SETTINGS["use_signatures"] is True


def test_combined_verdict_takes_the_higher_of_both_layers():
    from core.cli import combined_verdict

    assert combined_verdict(90, "CLEAN", "Normal") == "MALICIOUS"
    assert combined_verdict(40, "CLEAN", "Normal") == "SUSPICIOUS"
    assert combined_verdict(10, "CLEAN", "Normal") == "CLEAN"
    assert combined_verdict(10, "MALICIOUS", "Normal") == "MALICIOUS"
    assert combined_verdict(50, "CLEAN", "High") == "MALICIOUS"


def test_a_flagged_verdict_always_names_a_reason():
    """No MALICIOUS or SUSPICIOUS verdict may carry an empty findings list."""
    samples = [
        b"MZ" + bytes(range(256)) * 64 + b"your personal files are encrypted",
        b"powershell -enc AAAA" + bytes(range(256)) * 32,
        b"certutil -urlcache -f http://x",
        b"plain text" * 100,
    ]
    for data in samples:
        report = HeuristicScanner.scan_bytes(data, "sample.bin", "Normal")
        if report["verdict"] != "CLEAN":
            assert report["findings"], report["verdict"]


def test_one_family_of_evidence_alone_is_not_malicious():
    """Packed and nothing else is what every installer looks like."""
    data = b"MZ" + bytes(range(256)) * 64
    report = HeuristicScanner.scan_bytes(data, "installer.exe", "Normal")
    assert report["verdict"] != "MALICIOUS"


def test_a_hash_match_alone_is_malicious():
    signals = {"hash": ["Known malicious SHA-256: " + "de" * 32]}
    score, categories, _findings = HeuristicScanner.score_signals(signals)
    assert HeuristicScanner.verdict_for(score, categories, signals, "Normal") == "MALICIOUS"
