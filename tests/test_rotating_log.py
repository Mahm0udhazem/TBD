"""The log must stop growing, and the guard must not build IPv4 rules for IPv6."""

import os

from core.intrusion import BruteForceGuard, is_private
from core.rotating_log import RotatingLog


class _NoFirewall:
    def capabilities(self):
        return {"address_rules": False}

    def add_rule(self, *args, **kwargs):
        raise AssertionError("no rule should be built here")


def test_log_rotates_and_keeps_the_newest_lines(tmp_path):
    path = tmp_path / "tbd.log"
    log = RotatingLog(path, max_bytes=120, backups=2)
    for index in range(40):
        log.write(f"line {index}")
    log.close()
    assert path.exists()
    assert (tmp_path / "tbd.log.1").exists()
    assert (tmp_path / "tbd.log.2").exists()
    assert not (tmp_path / "tbd.log.3").exists()
    newest = path.read_text()
    assert "line 39" in newest
    assert os.path.getsize(path) <= 240


def test_log_creates_its_folder(tmp_path):
    path = tmp_path / "nested" / "deeper" / "tbd.log"
    log = RotatingLog(path)
    log.write("hello")
    log.close()
    assert path.read_text().strip() == "hello"


def test_private_detection_covers_ipv6():
    assert is_private("::1")
    assert is_private("fe80::1")
    assert is_private("fd00::5")
    assert is_private("::ffff:192.168.1.4")
    assert not is_private("2001:db8::1")
    assert not is_private("203.0.113.9")
    assert is_private("10.1.2.3")
    # Fail closed: an address that does not parse is not "this network".
    assert not is_private("")
    assert not is_private("not-an-address")
    assert not is_private("172.junk.0.1")
    assert not is_private(None)


def test_ipv6_failure_is_reported_not_banned():
    guard = BruteForceGuard(_NoFirewall(), threshold=2)
    for _ in range(4):
        guard._record("2001:db8::1")
    assert any("IPv6" in error for error in guard.errors)
    assert guard.snapshot()["bans"] == []


def test_ipv4_private_failure_is_never_banned():
    guard = BruteForceGuard(_NoFirewall(), threshold=2)
    for _ in range(4):
        guard._record("192.168.0.7")
    assert guard.errors == []
    assert guard.snapshot()["pending"] == {}
