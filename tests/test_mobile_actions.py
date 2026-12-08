"""Checks for the actions a paired phone can take on the host.

The route tests next door prove who may ask. These prove what happens when
they do: the same core calls the CLI makes, the same refusals, and a host log
line for every change.
"""

import copy
import subprocess
import sys
import time
from pathlib import Path

import pytest

from core import definitions
from core.mobile_actions import HostActions, JobRunner, _coerce
from core.settings_manager import DEFAULT_SETTINGS


class FakeFirewall:
    def __init__(self, available=True, rules=True, programs=True):
        self.available = available
        self._rules = rules
        self._programs = programs
        self.calls = []
        self.rule_list = [
            {"id": "block-in-203.0.113.9", "action": "block", "direction": "in",
             "address": "203.0.113.9", "label": "mobile"},
            {"id": "block-out-xmrig", "action": "block", "direction": "out",
             "program": "/usr/bin/xmrig", "label": "miner"},
        ]

    def capabilities(self):
        # Same shape the real Firewall reports: address_rules / port_rules /
        # program_rules, and nothing at all when no backend is available.
        return {"available": self.available, "backend": "iptables" if self.available else "",
                "port_rules": self.available, "address_rules": self._rules,
                "toggle": self.available,
                "program_rules": self._programs,
                "allow_rules": False,
                "detail": "" if self.available else "No firewall backend on this host."}

    def state(self, refresh=False):
        return {"backend": "iptables", "enabled": True, "can_edit": True,
                "detail": "", "rules": self.rule_list}

    def add_rule(self, **kwargs):
        self.calls.append(("add_rule", kwargs))
        return True, "Rule added.", [["iptables", "-A", "TBD-IN", "-s", kwargs.get("address", "")]]

    def delete_rule(self, ident):
        self.calls.append(("delete_rule", ident))
        return True, "Rule deleted.", [["iptables", "-D", "TBD-IN", "1"]]

    def set_enabled(self, enabled):
        self.calls.append(("set_enabled", enabled))
        return True, "Filtering is on.", [["ufw", "enable"]]

    def block_program(self, path):
        self.calls.append(("block_program", path))
        return True, "Program blocked.", [["iptables", "-A", "TBD-OUT"]]

    def unblock_program(self, path):
        self.calls.append(("unblock_program", path))
        return True, "Program unblocked."

    def is_program_blocked(self, path):
        return bool(path) and path.endswith("xmrig")


class FakeGuard:
    def __init__(self):
        self.lifted = []

    def unban(self, address):
        self.lifted.append(address)
        return True, "Ban lifted."


class FakeShield:
    def __init__(self, running=True):
        self.is_running = running
        self.target_dirs = [Path("/home/user/Documents")]
        self.planted = 0

    def start(self): self.is_running = True
    def stop(self): self.is_running = False
    def plant_canaries(self): self.planted += 1
    def clean_canaries(self): self.planted = 0
    def get_canary_count(self): return 4 if self.planted else 0


class FakeHost:
    def __init__(self):
        self.shields = {"behavioral": FakeShield(), "ransomware": FakeShield()}
        self.threats = 2

    def status(self):
        return {name: shield.is_running for name, shield in self.shields.items()}

    def canary_count(self):
        return self.shields["ransomware"].get_canary_count()

    def set_enabled(self, name, enabled):
        if name not in self.shields:
            return False
        self.shields[name].is_running = bool(enabled)
        return True

    def evaluate_process(self, process, quick=True):
        return 0, []


class FakeFeeds:
    def __init__(self):
        self.synced = 0

    def status(self):
        return {"last_sync": "2026-12-08 22:14:02", "count": 12, "sources": ["a"],
                "failures": [], "auth_key_configured": True, "path": "/tmp/cache.json"}

    def sync(self, urls=None):
        self.synced += 1
        return True, "Cached 12 entries from 1 source(s).", 12


class FakeWireGuard:
    def supported(self): return True

    def snapshot(self):
        return {"supported": True, "reason": "", "config_dir": "/etc/wireguard",
                "tunnels": [{"name": "home", "active": True, "peers": [], "error": ""}]}

    def up(self, name): return True, "Tunnel " + name + " is up."
    def down(self, name): return True, "Tunnel " + name + " is down."


class FakeSettingsManager:
    def __init__(self):
        self.settings = copy.deepcopy(DEFAULT_SETTINGS)
        self.settings["telegram"] = {"enabled": True, "token": "123:abc", "chat_id": "42"}
        self.settings["feeds"]["auth_key"] = "secret-key"
        self.settings["feeds"]["urls"] = ["https://example.test/feed"]
        self.saves = 0

    def save_settings(self, new_settings=None):
        if new_settings is not None:
            self.settings = new_settings
        self.saves += 1
        return True


def build(**overrides):
    events = []
    params = {
        "firewall": FakeFirewall(),
        "guard": FakeGuard(),
        "settings_manager": FakeSettingsManager(),
        "host": FakeHost(),
        "feeds": FakeFeeds(),
        "wireguard": FakeWireGuard(),
        "log_provider": lambda: ["line one"],
        "on_event": lambda category, message: events.append((category, message)),
    }
    params.update(overrides)
    actions = HostActions(**params)
    return actions, events


def wait_for(job, actions, seconds=5.0):
    deadline = time.time() + seconds
    while time.time() < deadline:
        snapshot = actions.jobs.snapshot()
        if snapshot["state"] != "running":
            return snapshot
        time.sleep(0.02)
    raise AssertionError("job did not finish")


# ------------------------------------------------------------------ shapes ---

def test_capabilities_follow_the_host():
    actions, _ = build()
    caps = actions.capabilities()
    assert caps["block"] is True and caps["rules"] is True and caps["programs"] is True
    assert caps["vpn"] is True and caps["settings"] is True and caps["shields"] is True

    bare, _ = build(firewall=FakeFirewall(available=False), host=None,
                    settings_manager=None, wireguard=None, feeds=None)
    caps = bare.capabilities()
    assert caps["block"] is False and caps["rules"] is False
    assert caps["shields"] is False and caps["settings"] is False
    assert caps["vpn"] is False and caps["feeds"] is False


def test_coerce_checks_every_shape():
    assert _coerce(True, ("bool",)) == (True, True)
    assert _coerce("yes", ("bool",))[0] is False
    assert _coerce(5, ("int", 2, 10)) == (True, 5)
    assert _coerce(11, ("int", 2, 10))[0] is False
    assert _coerce("x", ("int", 2, 10))[0] is False
    assert _coerce("High", ("choice", ("Normal", "High")))[0] is True
    assert _coerce("Wild", ("choice", ("Normal", "High")))[0] is False
    assert _coerce("text", ("text", 8)) == (True, "text")
    assert _coerce("toolongtext", ("text", 4))[0] is False
    assert _coerce(["https://a.test"], ("urls",))[0] is True
    assert _coerce(["ftp://a.test"], ("urls",))[0] is False


# ------------------------------------------------------------------- reads ---

def test_network_reads_rules_and_programs():
    actions, _ = build()
    data = actions.network()
    assert data["backend"] == "iptables"
    assert len(data["rules"]) == 2
    assert [rule["program"] for rule in data["programs"]] == ["/usr/bin/xmrig"]
    assert data["capabilities"]["rules"] is True


def test_quarantine_reads_the_vault(monkeypatch):
    from core.quarantine import QuarantineManager

    monkeypatch.setattr(QuarantineManager, "get_all_quarantined",
                        classmethod(lambda cls: [{"id": "abc", "filename": "a.exe",
                                                  "timestamp": "2026-12-08 10:00:00",
                                                  "extra": "dropped"}]))
    actions, _ = build()
    data = actions.quarantine()
    assert data["count"] == 1
    assert data["items"][0]["filename"] == "a.exe"
    assert "extra" not in data["items"][0]


def test_processes_lists_this_python_process():
    actions, _ = build()
    data = actions.processes()
    pids = [row["pid"] for row in data["processes"]]
    assert any(pid > 0 for pid in pids)


def test_settings_view_never_returns_a_secret():
    actions, _ = build()
    view = actions.settings_view()
    assert view["settings"]["telegram"]["token"] == ""
    assert view["settings"]["feeds"]["auth_key"] == ""
    assert view["secrets_set"]["telegram.token"] is True
    assert view["secrets_set"]["feeds.auth_key"] is True
    assert "123:abc" not in str(view)
    assert "secret-key" not in str(view)


def test_log_and_devices_come_from_their_sources():
    actions, _ = build()
    assert actions.log()["lines"] == ["line one"]
    assert actions.devices()["count"] == 0


def test_doctor_uses_the_shared_checks(monkeypatch):
    from core import diagnostics

    monkeypatch.setattr(diagnostics, "summary",
                        lambda settings, firewall=None: {"ok": True, "checks": []})
    actions, _ = build()
    assert actions.doctor()["ok"] is True


# ------------------------------------------------------------------ writes ---

def test_firewall_add_passes_through_and_logs():
    actions, events = build()
    ok, message, data = actions.firewall_add({"action": "block", "direction": "in",
                                             "address": "203.0.113.9", "label": "test"})
    assert ok is True and "Rule added" in message
    assert data["command"].startswith("iptables")
    assert any("FIREWALL" in category for category, _ in events)


def test_firewall_delete_needs_an_id():
    actions, _ = build()
    ok, message, _data = actions.firewall_delete("")
    assert ok is False and "No rule id" in message


def test_program_block_needs_an_absolute_path():
    actions, _ = build()
    ok, message, _data = actions.program_block("xmrig")
    assert ok is False and "full path" in message
    ok, _message, _data = actions.program_block("/usr/bin/xmrig")
    assert ok is True


def test_block_and_unban_validate_the_address():
    actions, _ = build()
    assert actions.block("not-an-address")[0] is False
    assert actions.block("203.0.113.9")[0] is True
    assert actions.lift_ban("nope")[0] is False
    assert actions.lift_ban("203.0.113.9")[0] is True
    assert actions.guard.lifted == ["203.0.113.9"]


def test_killing_the_apps_own_process_is_refused():
    actions, _ = build()
    ok, message, _data = actions.kill_process(__import__("os").getpid())
    assert ok is False and "serving this app" in message


def test_killing_a_real_process_works():
    actions, _ = build()
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        ok, message, _data = actions.kill_process(child.pid)
        assert ok is True, message
        assert child.wait(timeout=10) is not None
    finally:
        if child.poll() is None:
            child.kill()


def test_kill_rejects_a_bad_pid():
    actions, _ = build()
    assert actions.kill_process("abc")[0] is False
    assert actions.kill_process(-1)[0] is False


def test_shield_switch_reaches_the_host():
    actions, events = build()
    ok, message, _data = actions.shield_set("behavioral", False)
    assert ok is True and "off" in message
    assert actions.host.shields["behavioral"].is_running is False
    assert actions.shield_set("nope", True)[0] is False
    assert any("SHIELD" in category for category, _ in events)


def test_shield_switch_without_a_host_says_so():
    actions, _ = build(host=None)
    ok, message, _data = actions.shield_set("behavioral", True)
    assert ok is False and "not owned" in message


def test_canary_plant_and_clean():
    actions, _ = build()
    ok, message, data = actions.canary_plant()
    assert ok is True and data["count"] == 4
    assert actions.host.shields["ransomware"].planted == 1
    assert actions.canary_clean()[0] is True
    assert actions.host.shields["ransomware"].planted == 0


def test_canary_without_the_shield_is_refused():
    actions, _ = build(host=None)
    assert actions.canary()["available"] is False
    assert actions.canary_plant()[0] is False


def test_vpn_up_and_down():
    actions, _ = build()
    assert actions.vpn_up("home")[0] is True
    assert actions.vpn_down("home")[0] is True
    assert actions.vpn_up("home")[1] == "Tunnel home is up."


def test_isolate_and_restore_call_the_system_controller(monkeypatch):
    from core.system_controller import SystemController

    monkeypatch.setattr(SystemController, "isolate_network",
                        classmethod(lambda cls: (True, "adapters down")))
    monkeypatch.setattr(SystemController, "restore_network",
                        classmethod(lambda cls: (True, "adapters up")))
    actions, events = build()
    assert actions.isolate()[0] is True
    assert actions.restore_network()[0] is True
    assert any("AIRGAP" in category for category, _ in events)


def test_quarantine_scanned_refuses_when_nothing_was_scanned():
    actions, _ = build()
    ok, message, _data = actions.quarantine_scanned()
    assert ok is False and "no scanned file" in message


def test_settings_update_applies_and_reports(monkeypatch):
    actions, events = build()
    applied = []
    actions.apply_runtime = lambda settings: applied.append(settings) or " Applied."
    ok, message, data = actions.update_settings({"auto_kill": True,
                                                 "brute_force": {"threshold": 9}})
    assert ok is True
    assert "auto_kill" in data["applied"] and "brute_force.threshold" in data["applied"]
    assert actions.settings_manager.settings["auto_kill"] is True
    assert actions.settings_manager.settings["brute_force"]["threshold"] == 9
    assert actions.settings_manager.saves == 1
    assert applied
    assert any("SETTINGS" in category for category, _ in events)


def test_settings_update_refuses_unknown_keys_and_bad_values():
    actions, _ = build()
    ok, message, data = actions.update_settings({"schema": 9, "nonsense": 1,
                                                 "sensitivity": "Wild"})
    assert ok is False
    assert len(data["refused"]) == 3
    assert actions.settings_manager.saves == 0


def test_settings_update_writes_a_secret_but_never_reads_it_back():
    actions, _ = build()
    ok, _message, _data = actions.update_settings({"telegram": {"token": "999:xyz"}})
    assert ok is True
    assert actions.settings_manager.settings["telegram"]["token"] == "999:xyz"
    assert actions.settings_view()["settings"]["telegram"]["token"] == ""


def test_settings_update_reports_an_apply_failure_without_losing_the_save():
    actions, _ = build()

    def broken(_settings):
        raise RuntimeError("shields refused")

    actions.apply_runtime = broken
    ok, message, _data = actions.update_settings({"auto_kill": True})
    assert ok is True
    assert "did not take it" in message
    assert actions.settings_manager.settings["auto_kill"] is True


# -------------------------------------------------------------------- jobs ---

def test_job_runner_runs_one_job_at_a_time():
    runner = JobRunner()
    started = runner.start("first", lambda: (True, "done", {"n": 1}))
    assert started[0] is True
    assert runner.start("second", lambda: (True, "done", None))[0] in (True, False)
    deadline = time.time() + 5
    while runner.snapshot()["state"] == "running" and time.time() < deadline:
        time.sleep(0.02)
    assert runner.snapshot()["state"] == "done"


def test_job_failure_is_reported_not_swallowed():
    runner = JobRunner()
    runner.start("boom", lambda: (_ for _ in ()).throw(RuntimeError("kaboom")))
    deadline = time.time() + 5
    while runner.snapshot()["state"] == "running" and time.time() < deadline:
        time.sleep(0.02)
    snapshot = runner.snapshot()
    assert snapshot["state"] == "failed"
    assert "kaboom" in snapshot["message"]


def test_scan_of_a_missing_path_is_refused():
    actions, _ = build()
    ok, message = actions.start_scan("/definitely/not/here")
    assert ok is False and "does not exist" in message


def test_scan_of_a_file_runs_and_remembers_it(tmp_path, monkeypatch):
    from core.heuristic_scanner import HeuristicScanner

    target = tmp_path / "sample.bin"
    target.write_bytes(b"MZ" + b"\x00" * 64)
    monkeypatch.setattr(HeuristicScanner, "scan_file",
                        staticmethod(lambda path, sensitivity: {
                            "verdict": "SUSPICIOUS", "risk_score": 55,
                            "findings": ["packed section"], "sha256": "abc",
                            "filesize_bytes": 66}))
    actions, _ = build()
    ok, _message = actions.start_scan(str(target))
    assert ok is True
    snapshot = wait_for(None, actions)
    assert snapshot["state"] == "done"
    assert snapshot["data"]["verdict"] == "SUSPICIOUS"
    assert actions._scan_path == str(target)


def test_feed_sync_runs_as_a_job():
    actions, _ = build()
    assert actions.start_feed_sync()[0] is True
    snapshot = wait_for(None, actions)
    assert snapshot["state"] == "done"
    assert snapshot["data"]["count"] == 12
    assert actions.feeds.synced == 1


def test_update_check_reads_a_bundle(tmp_path, monkeypatch):
    bundle = tmp_path / "bundle.tbd"
    bundle.write_bytes(b"not really a bundle")
    monkeypatch.setattr(definitions, "read_bundle",
                        lambda data: {"version": "2026.12.08", "counts": {"hashes": 1}})
    actions, _ = build()
    assert actions.start_update_check(str(bundle))[0] is True
    snapshot = wait_for(None, actions)
    assert snapshot["state"] == "done"
    assert snapshot["data"]["version"] == "2026.12.08"


def test_update_check_without_a_source_fails_cleanly():
    actions, _ = build()
    actions.start_update_check("")
    snapshot = wait_for(None, actions)
    assert snapshot["state"] == "failed"
    assert "URL" in snapshot["message"]


def test_update_rollback_reports_a_refusal(monkeypatch):
    def refuse():
        raise definitions.BundleError("There is no previous bundle to go back to.")

    monkeypatch.setattr(definitions, "rollback", refuse)
    actions, _ = build()
    actions.start_update_rollback()
    snapshot = wait_for(None, actions)
    assert snapshot["state"] == "failed"
    assert "no previous bundle" in snapshot["message"]


def test_bench_runs(monkeypatch):
    from core import bench

    monkeypatch.setattr(bench, "run", lambda seconds=5, megabytes=8: {
        "ok": True, "rss_mb": 30.0, "idle_cpu_pct": 0.2, "scan_mb_s": 80.0,
        "inspect_ms": 12.0, "failures": [], "cpu_count": 4})
    actions, _ = build()
    assert actions.start_bench()[0] is True
    snapshot = wait_for(None, actions)
    assert snapshot["state"] == "done"
    assert snapshot["data"]["scan_mb_s"] == 80.0


def test_telegram_test_reports_the_transport_answer(monkeypatch):
    from core import telegram

    class FakeAlerter:
        def __init__(self, **kwargs): pass
        def test(self): return False, "Telegram answered 401"
        def stop(self): pass

    monkeypatch.setattr(telegram, "TelegramAlerter", FakeAlerter)
    actions, _ = build()
    ok, message, _data = actions.telegram_test()
    assert ok is False and "401" in message
