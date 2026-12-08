"""Tests for the firewall engine.

The Windows and macOS backends cannot be executed on the machine that runs
these tests, so they are checked by inspecting the command lines they build.
That is the honest limit: a passing test proves the command is well formed,
not that Windows accepted it.
"""

import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from core.firewall import (  # noqa: E402
    Firewall, Runner, is_root, program_key, rule_id, valid_address, valid_port,
)


@pytest.fixture
def linux_firewall(monkeypatch):
    monkeypatch.setenv("TBD_FIREWALL_BACKEND", "iptables")
    return Firewall(Runner(dry_run=True))


@pytest.fixture
def windows_firewall(monkeypatch):
    monkeypatch.setenv("TBD_FIREWALL_BACKEND", "powershell")
    return Firewall(Runner(dry_run=True))


def test_port_validation():
    assert valid_port("")
    assert valid_port("22")
    assert valid_port("8000-8010")
    assert not valid_port("0")
    assert not valid_port("70000")
    assert not valid_port("8080; rm -rf /")
    assert not valid_port("abc")


def test_address_validation():
    assert valid_address("")
    assert valid_address("1.2.3.4")
    assert valid_address("10.0.0.0/8")
    assert valid_address("2001:db8::1")
    assert not valid_address("not-an-address")
    assert not valid_address("999.1.1.1")


def test_rule_id_is_stable_and_specific():
    first = rule_id("block", "in", "", "22", "tcp", "1.2.3.4")
    second = rule_id("block", "in", "", "22", "tcp", "1.2.3.4")
    other = rule_id("block", "out", "", "22", "tcp", "1.2.3.4")
    assert first == second
    assert first != other


def test_capabilities_follow_the_backend(linux_firewall, windows_firewall):
    linux = linux_firewall.capabilities()
    windows = windows_firewall.capabilities()
    assert linux["backend"] == "iptables"
    assert linux["port_rules"] and linux["address_rules"]
    assert not linux["program_rules"]
    assert not linux["allow_rules"]
    assert windows["program_rules"] and windows["allow_rules"]


def test_inbound_address_rule_matches_on_source(linux_firewall):
    ok, _message, commands = linux_firewall.add_rule(
        "block", "in", address="45.9.1.2", port="22", protocol="tcp", label="ssh"
    )
    assert ok
    rule = commands[-1]
    assert rule[:3] == ["iptables", "-A", "TBD-IN"]
    assert "-s" in rule and rule[rule.index("-s") + 1] == "45.9.1.2"
    assert "-d" not in rule
    assert "--dport" in rule
    assert "tbd:" in " ".join(rule)


def test_outbound_rule_matches_on_destination(linux_firewall):
    ok, _message, commands = linux_firewall.add_rule(
        "block", "out", port="4444", protocol="tcp"
    )
    assert ok
    rule = commands[-1]
    assert rule[:3] == ["iptables", "-A", "TBD-OUT"]
    assert rule[rule.index("-j") + 1] == "DROP"


def test_chains_are_created_and_hooked(linux_firewall):
    _ok, _message, commands = linux_firewall.add_rule("block", "out", port="25")
    joined = [" ".join(part) for part in commands]
    assert "iptables -N TBD-OUT" in joined
    assert any("-I OUTPUT 1 -j TBD-OUT" in line for line in joined)


def test_rejects_a_rule_with_no_target(linux_firewall):
    ok, message, commands = linux_firewall.add_rule("block", "out")
    assert not ok
    assert "program, a port or an address" in message
    assert commands == []


def test_rejects_allow_rules_where_they_do_nothing(linux_firewall):
    ok, message, _commands = linux_firewall.add_rule("allow", "out", port="443")
    assert not ok
    assert "block rules" in message


def test_rejects_program_rules_on_linux(linux_firewall):
    ok, message, _commands = linux_firewall.add_rule(
        "block", "out", program="/usr/bin/curl"
    )
    assert not ok
    assert "per program" in message


def test_windows_program_rule_is_quoted(windows_firewall):
    ok, _message, commands = windows_firewall.add_rule(
        "block", "out", program=r"C:\Program Files\App\app.exe"
    )
    assert ok
    script = commands[0][-1]
    assert "New-NetFirewallRule" in script
    assert "-DisplayName 'TBD-" in script
    assert "'C:\\Program Files\\App\\app.exe'" in script


def test_windows_rule_name_escapes_quotes(windows_firewall):
    ok, _message, commands = windows_firewall.add_rule(
        "block", "out", program="/tmp/it's here"
    )
    assert ok
    assert "''s here'" in commands[0][-1]


def test_parse_iptables_rule_reads_our_comment_only():
    # iptables quotes a comment that contains a space
    line = ('-A TBD-IN -p tcp -s 1.2.3.4 --dport 22 -m comment '
            '--comment "tbd:abc123 ssh" -j DROP')
    parsed = Firewall._parse_iptables_rule(line, "in")
    assert parsed["id"] == "abc123"
    assert parsed["action"] == "block"
    assert parsed["port"] == "22"
    assert parsed["address"] == "1.2.3.4"
    assert parsed["label"] == "ssh"

    plain = ('-A TBD-OUT -p tcp --dport 25 -m comment '
             '--comment tbd:def456 -j DROP')
    parsed_plain = Firewall._parse_iptables_rule(plain, "out")
    assert parsed_plain["id"] == "def456"
    assert parsed_plain["label"] == ""

    foreign = "-A TBD-IN -p tcp --dport 22 -j DROP"
    assert Firewall._parse_iptables_rule(foreign, "in") == {}


def test_state_is_reported_when_no_backend_exists(monkeypatch):
    monkeypatch.setenv("TBD_FIREWALL_BACKEND", "none")
    firewall = Firewall(Runner(dry_run=True))
    state = firewall.state(refresh=True)
    assert state["backend"] == "none"
    assert state["rules"] == []
    assert "No supported firewall" in state["detail"]


def test_root_check_is_skipped_for_a_dry_run(linux_firewall):
    if is_root():
        pytest.skip("already root, nothing to prove")
    ok, _message, commands = linux_firewall.add_rule("block", "out", port="8080")
    assert ok and commands


def test_blocked_programs_reads_the_state_once(monkeypatch):
    """The process table asks about every process, so it must not re-read.

    One state read per pass is the whole point: on Windows a state read is two
    PowerShell processes, and doing that per row froze the interface.
    """
    import time

    monkeypatch.setenv("TBD_FIREWALL_BACKEND", "none")
    firewall = Firewall(Runner(dry_run=True))
    firewall._state = {
        "rules": [
            {"action": "block", "program": "/usr/bin/curl"},
            {"action": "allow", "program": "/usr/bin/wget"},
            {"action": "block", "program": ""},
        ]
    }
    firewall._state_at = time.monotonic()

    reads = []
    original = firewall.state

    def counting_state(refresh: bool = False):
        reads.append(refresh)
        return original(refresh=refresh)

    firewall.state = counting_state

    blocked = firewall.blocked_programs()
    assert len(reads) == 1
    assert blocked == {program_key("/usr/bin/curl")}
    assert firewall.is_program_blocked("/usr/bin/curl")
    assert not firewall.is_program_blocked("/usr/bin/wget")
    assert not firewall.is_program_blocked("")
    # One read per call, never one per rule or one per process.
    assert len(reads) == 3, reads
