"""The VPN client: profiles, the OpenVPN process, the kill switch, and the
phone route.

The process tests use a stub program in place of openvpn, so the supervision
loop is exercised for real - spawn, watch the log, give up on a deadline, stop
with a signal - without needing a server to dial. What the stub cannot prove is
that a real OpenVPN server accepts the profile, and nothing here claims it can.
"""

import json
import os
import stat
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from core import mobile  # noqa: E402
from core.firewall import Runner  # noqa: E402
from core.killswitch import KillSwitch  # noqa: E402
from core.mobile import MobileApp  # noqa: E402
from core.mobile_actions import HostActions  # noqa: E402
from core.openvpn import OpenVPN, parse_profile  # noqa: E402
from core.settings_manager import SettingsManager  # noqa: E402
from core.vpn import VPNClient, sniff  # noqa: E402
from core.wireguard import WireGuard, parse_config  # noqa: E402

WIREGUARD_PROFILE = """[Interface]
PrivateKey = cHJpdmF0ZS1rZXktZm9yLXRlc3RzLW9ubHktbm90LXJlYWwtMTIzNDU2Nzg5
Address = 10.66.0.2/32
DNS = 10.66.0.1, 1.1.1.1

[Peer]
PublicKey = cHVibGljLWtleS1mb3ItdGVzdHMtb25seS1ub3QtcmVhbC0xMjM0NTY3OA==
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
"""

OPENVPN_PROFILE = """client
dev tun
proto udp
remote vpn.office.example 1194
remote-cert-tls server
dhcp-option DNS 10.8.0.1
<ca>
-----BEGIN CERTIFICATE-----
not a real certificate
-----END CERTIFICATE-----
</ca>
"""

FAKE_OPENVPN = """#!/usr/bin/env python3
import os, sys, time
args = sys.argv[1:]
log = args[args.index("--log") + 1]
pidfile = args[args.index("--writepid") + 1]
with open(pidfile, "w") as handle:
    handle.write(str(os.getpid()))
mode = os.environ.get("FAKE_OVPN_MODE", "good")

def write(line):
    with open(log, "a") as handle:
        handle.write(line + "\\n")

write("OpenVPN 2.6.0 fake client starting")
if mode == "fail":
    write("AUTH_FAILED")
    sys.exit(1)
if mode == "hang":
    while True:
        time.sleep(0.2)
write("TUN/TAP device tun9 opened")
write("Initialization Sequence Completed")
while True:
    time.sleep(0.2)
"""


# ------------------------------------------------------------------ fakes ---

class ScriptedRunner:
    """Answers commands by substring, so a plan can be checked end to end."""

    def __init__(self, answers=None, dry_run=False):
        self.answers = answers or {}
        self.commands = []
        self.dry_run = dry_run

    def run(self, command, timeout=25):
        self.commands.append(list(command))
        if self.dry_run:
            return 0, ""
        joined = " ".join(str(part) for part in command)
        for key, value in self.answers.items():
            if key in joined:
                return value
        return 0, ""

    def joined(self):
        return [" ".join(str(part) for part in command) for command in self.commands]


class FakeBackend:
    """One transport, with the same four methods the real ones have."""

    def __init__(self, directory: Path, entries: list):
        self.directory = Path(directory)
        self.entries = entries
        self.calls = []

    def path(self, name):
        return self.directory / (name + ".conf")

    def snapshot(self):
        return {"supported": True, "reason": "", "tunnels": [dict(item) for item in self.entries]}

    def up(self, name):
        self.calls.append(("up", name))
        return True, "Tunnel " + name + " is up."

    def down(self, name):
        self.calls.append(("down", name))
        return True, "Tunnel " + name + " is down."

    def remove(self, name):
        return True, "Removed " + name + "."

    def store_credentials(self, name, username, password):
        return True, "Credentials stored."


class EmptyBackend(FakeBackend):
    def __init__(self, directory: Path):
        super().__init__(directory, [])

    def path(self, name):
        return self.directory / (name + ".ovpn")


class FakeKillSwitch:
    def __init__(self):
        self.armed_with = None
        self.disarmed = 0
        self.available = True

    def status(self):
        return {"available": self.available, "backend": "iptables", "armed": bool(self.armed_with),
                "verified": bool(self.armed_with), "interface": "wg0", "tunnel": "wg0",
                "detail": "", "can_edit": True}

    def enable(self, tunnel):
        self.armed_with = tunnel
        return True, "Kill switch armed on " + tunnel.get("interface", ""), []

    def disable(self):
        self.disarmed += 1
        self.armed_with = None
        return True, "Kill switch off.", []


def entry(name="wg0", kind="wireguard", active=True, interface="wg0"):
    return {
        "name": name, "kind": kind, "active": active, "interface": interface,
        "peers": [], "peers_available": True, "error": "", "detail": "",
        "dns": ["10.66.0.1"],
        "endpoints": [{"host": "vpn.example.com", "ip": "203.0.113.7", "port": "51820",
                       "proto": "udp"}],
    }


# ------------------------------------------------------------- wireguard ---

def test_wireguard_profile_parses_the_server_and_the_dns():
    profile = parse_config(WIREGUARD_PROFILE)
    assert profile["error"] == ""
    assert profile["has_private_key"] is True
    assert profile["dns"] == ["10.66.0.1", "1.1.1.1"]
    assert profile["peers"][0]["endpoint"] == {"host": "vpn.example.com", "port": "51820"}
    assert "private-key" not in json.dumps(profile).lower()


def test_wireguard_profile_without_a_private_key_is_not_a_client():
    profile = parse_config("[Interface]\nAddress = 10.0.0.2/32\n[Peer]\nPublicKey = abc\n")
    assert "PrivateKey" in profile["error"]


def test_wireguard_import_copies_the_file_private_and_refuses_to_clobber(tmp_path):
    source = tmp_path / "wg0.conf"
    source.write_text(WIREGUARD_PROFILE, encoding="utf-8")
    wireguard = WireGuard(tmp_path / "managed")

    ok, message, name = wireguard.import_config(source)
    assert ok and name == "wg0", message
    saved = tmp_path / "managed" / "wg0.conf"
    assert saved.read_text(encoding="utf-8") == WIREGUARD_PROFILE
    assert stat.S_IMODE(os.stat(saved).st_mode) == 0o600

    ok, message, _name = wireguard.import_config(source)
    assert ok is False and "already imported" in message
    ok, message, _name = wireguard.import_config(source, overwrite=True)
    assert ok is True


def test_wireguard_import_refuses_a_file_that_is_not_a_profile(tmp_path):
    source = tmp_path / "notes.conf"
    source.write_text("just some text\n", encoding="utf-8")
    ok, message, _name = WireGuard(tmp_path / "managed").import_config(source)
    assert ok is False and "PrivateKey" in message


# --------------------------------------------------------------- openvpn ---

def test_openvpn_profile_parses_remotes_dns_and_inline_certificates():
    profile = parse_profile(OPENVPN_PROFILE)
    assert profile["error"] == ""
    assert profile["remotes"] == [{"host": "vpn.office.example", "port": "1194", "proto": ""}]
    assert profile["dns"] == ["10.8.0.1"]
    assert profile["inline"] == ["ca"]
    assert profile["needs_auth"] is False


def test_openvpn_import_refuses_a_profile_with_no_remote(tmp_path):
    source = tmp_path / "broken.ovpn"
    source.write_text("client\ndev tun\n", encoding="utf-8")
    ok, message, _name = OpenVPN(tmp_path / "managed").import_profile(source)
    assert ok is False and "remote" in message


def test_openvpn_import_brings_the_files_the_profile_points_at(tmp_path):
    source = tmp_path / "office.ovpn"
    source.write_text(OPENVPN_PROFILE.replace(
        "client\n", "client\nca ca.crt\n"), encoding="utf-8")
    (tmp_path / "ca.crt").write_text("-----BEGIN CERTIFICATE-----\nx\n", encoding="utf-8")
    openvpn = OpenVPN(tmp_path / "managed")
    ok, message, name = openvpn.import_profile(source)
    assert ok, message
    assert (tmp_path / "managed" / "ca.crt").exists()
    assert name == "office"


def test_openvpn_up_reports_up_when_the_log_says_so(tmp_path):
    binary = _fake_binary(tmp_path)
    openvpn = OpenVPN(tmp_path / "profiles", binary=str(binary), timeout=6)
    _install(openvpn, tmp_path, "office", OPENVPN_PROFILE)
    ok, message = openvpn.up("office")
    try:
        assert ok, message
        assert "tun9" in message
        status = openvpn.status("office")
        assert status["active"] is True
        assert status["interface"] == "tun9"
    finally:
        openvpn.down("office")
    assert openvpn.status("office")["active"] is False


def test_openvpn_up_stops_on_an_authentication_failure(tmp_path, monkeypatch):
    monkeypatch.setenv("FAKE_OVPN_MODE", "fail")
    binary = _fake_binary(tmp_path)
    openvpn = OpenVPN(tmp_path / "profiles", binary=str(binary), timeout=6)
    _install(openvpn, tmp_path, "office", OPENVPN_PROFILE)
    ok, message = openvpn.up("office")
    assert ok is False
    assert "AUTH_FAILED" in message
    assert openvpn.status("office")["active"] is False


def test_openvpn_up_gives_up_on_the_deadline_and_stops_the_process(tmp_path, monkeypatch):
    monkeypatch.setenv("FAKE_OVPN_MODE", "hang")
    binary = _fake_binary(tmp_path)
    openvpn = OpenVPN(tmp_path / "profiles", binary=str(binary), timeout=1.5)
    _install(openvpn, tmp_path, "office", OPENVPN_PROFILE)
    started = time.monotonic()
    ok, message = openvpn.up("office")
    elapsed = time.monotonic() - started
    assert ok is False
    assert "did not finish connecting" in message
    assert elapsed < 6
    assert openvpn.status("office")["active"] is False


def test_openvpn_down_stops_a_running_tunnel(tmp_path):
    binary = _fake_binary(tmp_path)
    openvpn = OpenVPN(tmp_path / "profiles", binary=str(binary), timeout=6)
    _install(openvpn, tmp_path, "office", OPENVPN_PROFILE)
    ok, message = openvpn.up("office")
    assert ok, message
    ok, message = openvpn.down("office")
    assert ok, message
    assert openvpn.status("office")["active"] is False


def test_openvpn_refuses_to_connect_when_it_needs_a_password_first(tmp_path):
    binary = _fake_binary(tmp_path)
    openvpn = OpenVPN(tmp_path / "profiles", binary=str(binary), timeout=6)
    _install(openvpn, tmp_path, "office",
             OPENVPN_PROFILE.replace("client\n", "client\nauth-user-pass\n"))
    ok, message = openvpn.up("office")
    assert ok is False
    assert "credentials" in message


def test_openvpn_credentials_are_written_private(tmp_path):
    openvpn = OpenVPN(tmp_path / "profiles", binary="/bin/true")
    _install(openvpn, tmp_path, "office", OPENVPN_PROFILE)
    ok, message = openvpn.store_credentials("office", "alice", "hunter2-not-real")
    assert ok, message
    path = openvpn.credentials_path("office")
    assert path.read_text(encoding="utf-8") == "alice\nhunter2-not-real\n"
    assert stat.S_IMODE(os.stat(path).st_mode) == 0o600
    assert "hunter2" not in message


# ------------------------------------------------------------ kill switch ---

def test_killswitch_plan_allows_the_tunnel_and_drops_the_rest(tmp_path):
    killswitch = KillSwitch(runner=Runner(dry_run=True), backend="iptables",
                            state_path=tmp_path / "ks.json")
    plan = killswitch.plan(entry())
    joined = [" ".join(command) for command in plan]
    assert "iptables -A TBD-KILL -o wg0 -j ACCEPT" in joined
    assert "iptables -A TBD-KILL -d 203.0.113.7 -p udp --dport 51820 -j ACCEPT" in joined
    assert joined[-2] == "iptables -A TBD-KILL -j DROP"
    assert joined[-1] == "iptables -I OUTPUT 1 -j TBD-KILL"


def test_killswitch_refuses_to_arm_without_an_interface(tmp_path):
    killswitch = KillSwitch(runner=Runner(dry_run=True), backend="iptables",
                            state_path=tmp_path / "ks.json")
    ok, message, commands = killswitch.enable(entry(interface=""))
    assert ok is False
    assert "interface" in message
    assert commands == []


def test_killswitch_dry_run_touches_nothing(tmp_path):
    runner = Runner(dry_run=True)
    killswitch = KillSwitch(runner=runner, backend="iptables", state_path=tmp_path / "ks.json")
    ok, message, commands = killswitch.enable(entry())
    assert ok is True and "Dry run" in message
    # The commands were recorded, not run: a dry-run runner keeps a history
    # and never reaches the operating system.
    assert runner.history[:len(commands)] == [list(command) for command in commands]
    assert not (tmp_path / "ks.json").exists()


def test_killswitch_windows_plan_blocks_outbound_and_allows_only_the_tunnel(tmp_path):
    killswitch = KillSwitch(runner=Runner(dry_run=True), backend="powershell",
                            state_path=tmp_path / "ks.json")
    joined = " | ".join(" ".join(command) for command in killswitch.plan(entry()))
    assert "Set-NetFirewallProfile -All -DefaultOutboundAction Block" in joined
    assert "-InterfaceAlias 'wg0'" in joined
    assert "-RemoteAddress 203.0.113.7" in joined
    assert "-Protocol UDP" in joined


def test_killswitch_remembers_the_old_windows_policy_and_puts_it_back(tmp_path):
    runner = ScriptedRunner({
        "Get-NetFirewallProfile": (0, '[{"Name":"Domain","Action":"Allow"},'
                                      '{"Name":"Private","Action":"Allow"}]'),
        "Measure-Object": (0, "4"),
    })
    killswitch = KillSwitch(runner=runner, backend="powershell", state_path=tmp_path / "ks.json")
    killswitch._is_root = lambda: True
    ok, message, _commands = killswitch.enable(entry())
    assert ok, message
    record = json.loads((tmp_path / "ks.json").read_text(encoding="utf-8"))
    assert record["armed"] is True
    assert record["previous_outbound"] == "Allow"
    assert record["interface"] == "wg0"

    ok, message, _commands = killswitch.disable()
    assert ok, message
    assert "Set-NetFirewallProfile -All -DefaultOutboundAction Allow" in " ".join(runner.joined())
    assert not (tmp_path / "ks.json").exists()


def test_killswitch_off_works_with_no_record(tmp_path):
    runner = ScriptedRunner()
    killswitch = KillSwitch(runner=runner, backend="iptables", state_path=tmp_path / "ks.json")
    killswitch._is_root = lambda: True
    ok, message, _commands = killswitch.disable()
    assert ok, message
    joined = runner.joined()
    assert "iptables -D OUTPUT -j TBD-KILL" in joined
    assert "iptables -X TBD-KILL" in joined


def test_killswitch_status_says_when_the_record_and_the_rules_disagree(tmp_path):
    (tmp_path / "ks.json").write_text(json.dumps({"armed": True, "interface": "wg0",
                                                  "backend": "iptables"}), encoding="utf-8")
    runner = ScriptedRunner({"iptables -C": (1, "Bad rule")})
    killswitch = KillSwitch(runner=runner, backend="iptables", state_path=tmp_path / "ks.json")
    state = killswitch.status()
    assert state["armed"] is True
    assert state["verified"] is False
    assert "killswitch off" in state["detail"]


# ------------------------------------------------------------- the client ---

def test_client_refuses_to_arm_the_kill_switch_with_no_running_tunnel(tmp_path):
    wireguard = FakeBackend(tmp_path, [entry(active=False)])
    killswitch = FakeKillSwitch()
    client = VPNClient({}, wireguard=wireguard, openvpn=EmptyBackend(tmp_path),
                       killswitch=killswitch)
    ok, message = client.killswitch_set(True)
    assert ok is False
    assert "Connect a tunnel first" in message
    assert killswitch.armed_with is None


def test_client_arms_the_kill_switch_on_connect_when_asked(tmp_path):
    wireguard = FakeBackend(tmp_path, [entry(active=True)])
    (tmp_path / "wg0.conf").write_text(WIREGUARD_PROFILE, encoding="utf-8")
    killswitch = FakeKillSwitch()
    client = VPNClient({"vpn": {"killswitch_on_connect": True}}, wireguard=wireguard,
                       openvpn=EmptyBackend(tmp_path), killswitch=killswitch)
    ok, message = client.up("wg0")
    assert ok, message
    assert killswitch.armed_with["interface"] == "wg0"
    assert "Kill switch armed" in message


def test_client_down_warns_that_the_kill_switch_still_blocks(tmp_path):
    wireguard = FakeBackend(tmp_path, [entry(active=True)])
    (tmp_path / "wg0.conf").write_text(WIREGUARD_PROFILE, encoding="utf-8")
    killswitch = FakeKillSwitch()
    killswitch.armed_with = entry()
    client = VPNClient({}, wireguard=wireguard, openvpn=EmptyBackend(tmp_path),
                       killswitch=killswitch)
    ok, message = client.down("wg0")
    assert ok, message
    assert "still armed" in message


def test_client_import_sniffs_the_kind_of_file(tmp_path):
    wireguard_file = tmp_path / "wg1.conf"
    wireguard_file.write_text(WIREGUARD_PROFILE, encoding="utf-8")
    openvpn_file = tmp_path / "office.ovpn"
    openvpn_file.write_text(OPENVPN_PROFILE, encoding="utf-8")
    assert sniff(wireguard_file) == "wireguard"
    assert sniff(openvpn_file) == "openvpn"

    client = VPNClient({"vpn": {"wireguard_dir": str(tmp_path / "wg"),
                                "openvpn_dir": str(tmp_path / "ovpn")}},
                       killswitch=FakeKillSwitch())
    ok, message, name = client.import_config(str(wireguard_file))
    assert ok and name == "wg1", message
    ok, message, name = client.import_config(str(openvpn_file))
    assert ok and name == "office", message
    ok, message, _name = client.import_config(str(tmp_path / "nothing.conf"))
    assert ok is False
    assert client.find("not-imported") == (None, None)
    assert client.up("not-imported")[0] is False


# ------------------------------------------------------------------- cli ---

def test_cli_vpn_list_names_both_kinds_and_the_kill_switch(tmp_path, monkeypatch, capsys):
    from core import cli

    config_dir = tmp_path / "cfg"
    config_dir.mkdir()
    monkeypatch.setattr(SettingsManager, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(SettingsManager, "CONFIG_FILE", config_dir / "settings.json")
    (config_dir / "settings.json").write_text(json.dumps({
        "vpn": {"wireguard_dir": str(tmp_path / "wg"), "openvpn_dir": str(tmp_path / "ovpn")},
    }), encoding="utf-8")
    (tmp_path / "wg").mkdir()
    (tmp_path / "wg" / "wg0.conf").write_text(WIREGUARD_PROFILE, encoding="utf-8")
    (tmp_path / "ovpn").mkdir()
    (tmp_path / "ovpn" / "office.ovpn").write_text(OPENVPN_PROFILE, encoding="utf-8")

    assert cli.main(["vpn", "list", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    kinds = {tunnel["kind"] for tunnel in payload["tunnels"]}
    assert kinds == {"wireguard", "openvpn"}
    assert "killswitch" in payload


def test_cli_vpn_killswitch_on_dry_run_prints_the_commands(tmp_path, monkeypatch, capsys):
    from core import cli

    config_dir = tmp_path / "cfg"
    config_dir.mkdir()
    monkeypatch.setattr(SettingsManager, "CONFIG_DIR", config_dir)
    monkeypatch.setattr(SettingsManager, "CONFIG_FILE", config_dir / "settings.json")
    monkeypatch.setattr("core.firewall.detect_backend", lambda: "iptables")
    monkeypatch.setattr("core.killswitch.config_root", lambda: tmp_path)
    (config_dir / "settings.json").write_text(json.dumps({
        "vpn": {"wireguard_dir": str(tmp_path / "wg")},
    }), encoding="utf-8")
    code = cli.main(["vpn", "killswitch", "on", "--dry-run"])
    output = capsys.readouterr().out
    assert code == 1
    # With no tunnel up there is nothing to allow, so the honest answer is a
    # refusal rather than a rule set that cuts the host off.
    assert "Connect a tunnel first" in output


# ---------------------------------------------------------------- phone ---

class FakeFirewall:
    def capabilities(self):
        return {"available": True, "backend": "iptables", "detail": ""}


class FakeKillSwitchState:
    def available(self):
        return True


class FakeVpn:
    def __init__(self):
        self.calls = []
        self.killswitch = FakeKillSwitchState()

    def backends(self):
        return {"wireguard": {"supported": True, "reason": ""},
                "openvpn": {"supported": True, "reason": ""}}

    def snapshot(self):
        return {"supported": True, "tunnels": [entry()], "active": "wg0",
                "killswitch": {"available": True, "armed": False, "interface": ""},
                "dns": []}

    def up(self, name):
        self.calls.append(("up", name))
        return True, "Tunnel " + name + " is up."

    def down(self, name):
        self.calls.append(("down", name))
        return True, "Tunnel " + name + " is down."

    def switch(self, name, to=""):
        self.calls.append(("switch", name, to))
        return True, "Tunnel " + name + " now exits from " + (to or "the next server") + "."

    def public_ip(self):
        self.calls.append(("ip",))
        return True, "198.51.100.7"

    def killswitch_set(self, on, tunnel=""):
        self.calls.append(("killswitch", on, tunnel))
        return True, "Kill switch " + ("armed." if on else "off.")


@pytest.fixture()
def phone(tmp_path):
    vpn = FakeVpn()
    instance = MobileApp(
        state_provider=lambda: {"status_text": "Protected"},
        port=0, host="127.0.0.1",
        actions=HostActions(firewall=FakeFirewall(), vpn=vpn),
        devices_path=tmp_path / "devices.json",
        pairing_path=tmp_path / "pairing.json",
    )
    ok, message, _url = instance.start()
    assert ok, message
    instance.fake_vpn = vpn
    yield instance
    instance.stop()


def _request(instance, method, path, body=None, headers=None):
    import http.client

    connection = http.client.HTTPConnection("127.0.0.1", instance.port, timeout=10)
    payload = None if body is None else json.dumps(body).encode("utf-8")
    merged = {"Content-Type": "application/json"}
    merged.update(headers or {})
    connection.request(method, path, body=payload, headers=merged)
    response = connection.getresponse()
    data = response.read()
    connection.close()
    return response.status, (json.loads(data.decode("utf-8")) if data else {})


def _pair(instance):
    """Pair a phone and return the headers that phone would send."""
    code = instance.create_pairing_code()
    ok, message, result = instance.pair(code, "phone")
    assert ok, message
    return {"X-TBD-Client": "mobile",
            "Cookie": mobile.DEVICE_COOKIE + "=" + result["token"]}


def test_phone_cannot_use_the_vpn_before_it_is_paired(phone):
    status, payload = _request(phone, "POST", "/api/vpn/up", {"name": "wg0"},
                               {"X-TBD-Client": "mobile"})
    assert status == 401
    assert phone.fake_vpn.calls == []


def test_another_website_cannot_drive_the_vpn(phone):
    headers = _pair(phone)
    headers.pop("X-TBD-Client")
    headers["Origin"] = "https://evil.example"
    status, _payload = _request(phone, "POST", "/api/vpn/up", {"name": "wg0"},
                                headers)
    assert status == 403
    assert phone.fake_vpn.calls == []


def test_a_paired_phone_connects_and_arms_the_kill_switch(phone):
    headers = _pair(phone)
    status, payload = _request(phone, "POST", "/api/vpn/up",
                               {"name": "wg0"}, headers)
    assert status == 200, payload
    assert phone.fake_vpn.calls[-1] == ("up", "wg0")
    assert payload["ok"] is True

    status, state = _request(phone, "GET", "/api/vpn", None, headers)
    assert status == 200
    assert state["supported"] is True
    assert state["tunnels"][0]["active"] is True

    status, payload = _request(phone, "POST", "/api/vpn/killswitch",
                               {"on": True}, headers)
    assert status == 200, payload
    assert phone.fake_vpn.calls[-1] == ("killswitch", True, "")


def test_the_phone_can_read_the_tunnel_state(phone):
    headers = _pair(phone)
    status, payload = _request(phone, "GET", "/api/vpn", None, headers)
    assert status == 200, payload
    assert payload["tunnels"][0]["name"] == "wg0"
    assert payload["killswitch"]["available"] is True


# --------------------------------------------------------------- helpers ---

def _fake_binary(tmp_path: Path) -> Path:
    path = tmp_path / "fake-openvpn"
    path.write_text(FAKE_OPENVPN, encoding="utf-8")
    path.chmod(0o755)
    return path


def _install(openvpn: OpenVPN, tmp_path: Path, name: str, text: str):
    openvpn.config_dir.mkdir(parents=True, exist_ok=True)
    (openvpn.config_dir / (name + ".ovpn")).write_text(text, encoding="utf-8")


# ------------------------------------------------------ choosing a server ---

TWO_PEER_PROFILE = WIREGUARD_PROFILE + """
[Peer]
PublicKey = c2Vjb25kLXB1YmxpYy1rZXktZm9yLXRlc3RzLW9ubHktbm90LXJlYWw=
Endpoint = backup.example.com:51821
AllowedIPs = 0.0.0.0/0
"""


def test_a_profile_lists_every_server_it_can_exit_from(tmp_path):
    config_dir = tmp_path / "wg"
    config_dir.mkdir()
    (config_dir / "wg0.conf").write_text(TWO_PEER_PROFILE)
    rows = WireGuard(config_dir).servers("wg0")
    assert [row["label"] for row in rows] == ["vpn.example.com:51820",
                                             "backup.example.com:51821"]


def test_selecting_a_peer_keeps_the_interface_and_one_peer():
    from core.wireguard import select_peer

    text = select_peer(TWO_PEER_PROFILE, "backup.example.com", "51821")
    assert "backup.example.com:51821" in text
    assert "vpn.example.com" not in text
    assert text.count("[Peer]") == 1
    assert "PrivateKey" in text and "DNS = 10.66.0.1, 1.1.1.1" in text


def test_selecting_a_peer_that_is_not_listed_is_refused():
    from core.wireguard import select_peer

    with pytest.raises(ValueError):
        select_peer(TWO_PEER_PROFILE, "nowhere.example.com")


def test_wireguard_up_hands_wg_quick_a_private_copy_with_one_peer(tmp_path, monkeypatch):
    config_dir = tmp_path / "wg"
    config_dir.mkdir()
    (config_dir / "wg0.conf").write_text(TWO_PEER_PROFILE)
    seen = []

    def fake_run(command, timeout=20):
        seen.append(list(command))
        return 0, ""

    monkeypatch.setattr("core.wireguard._run", fake_run)
    monkeypatch.setattr(WireGuard, "supported", lambda self: True)
    monkeypatch.setattr(WireGuard, "reason", lambda self: "")
    wg = WireGuard(config_dir)
    ok, message = wg.up("wg0", server="backup.example.com")
    assert ok, message
    assert seen[-1][0] == "wg-quick" and seen[-1][1] == "up"
    chosen = Path(seen[-1][2])
    assert chosen.name == "wg0.conf"
    assert chosen != config_dir / "wg0.conf"
    body = chosen.read_text()
    assert "backup.example.com:51821" in body and "vpn.example.com" not in body
    assert stat.S_IMODE(chosen.stat().st_mode) & 0o077 == 0
    wg.down("wg0")
    assert not chosen.exists()


def test_openvpn_lists_its_remotes(tmp_path):
    config_dir = tmp_path / "ovpn"
    config_dir.mkdir()
    text = OPENVPN_PROFILE.replace(
        "remote vpn.office.example 1194",
        "remote vpn.office.example 1194\nremote backup.office.example 1195")
    (config_dir / "office.ovpn").write_text(text)
    rows = OpenVPN(config_dir, binary="/bin/true").servers("office")
    assert [row["label"] for row in rows] == ["vpn.office.example:1194",
                                             "backup.office.example:1195"]


def test_selecting_a_remote_comments_the_others_out():
    from core.openvpn import select_remote

    text = select_remote("client\nremote a.example 1194\nremote b.example 1195\n",
                         "b.example", "1195")
    assert "\nremote b.example 1195" in text
    assert "# remote a.example 1194" in text


class SwitchBackend:
    """One transport that answers with whatever the test scripted."""

    def __init__(self, directory: Path, servers: list, fail=(), active=""):
        self.directory = Path(directory)
        self._servers = servers
        self.fail = set(fail)
        self.up_calls = []
        self.down_calls = []
        self.active_server = active

    def path(self, name):
        return self.directory / (name + ".conf")

    def supported(self):
        return True

    def reason(self):
        return ""

    def snapshot(self):
        if not self.active_server:
            return {"supported": True, "reason": "", "tunnels": []}
        return {"supported": True, "reason": "", "tunnels": [
            {"name": "wg0", "kind": "wireguard", "active": True, "interface": "wg0",
             "peers": [{"endpoint": self.active_server}], "endpoints": [], "dns": [],
             "error": "", "detail": "", "peers_available": True}]}

    def servers(self, name):
        return [dict(row) for row in self._servers]

    def up(self, name, server=""):
        self.up_calls.append(server)
        if server in self.fail:
            return False, "Nothing answered at " + str(server) + "."
        self.active_server = server
        return True, "Tunnel " + name + " is up."

    def down(self, name):
        self.down_calls.append(name)
        self.active_server = ""
        return True, "Tunnel " + name + " is down."


class ScriptedKillSwitch:
    def __init__(self, armed=False, available=True):
        self.armed = armed
        self._available = available
        self.calls = []

    def available(self):
        return self._available

    def status(self):
        return {"available": self._available, "armed": self.armed,
                "tunnel": "wg0" if self.armed else "", "interface": "wg0",
                "detail": "OUTPUT jumps to TBD-KILL.", "can_edit": True}

    def enable(self, tunnel):
        self.calls.append("enable")
        self.armed = True
        return True, "Kill switch armed.", []

    def disable(self):
        self.calls.append("disable")
        self.armed = False
        return True, "Kill switch off.", []


TWO_SERVERS = [
    {"host": "a.example", "port": "51820", "proto": "udp", "label": "a.example:51820"},
    {"host": "b.example", "port": "51820", "proto": "udp", "label": "b.example:51820"},
]


def _switch_client(tmp_path, servers=None, fail=(), armed=False, available=True,
                   active=""):
    config_dir = tmp_path / "wg"
    config_dir.mkdir(exist_ok=True)
    (config_dir / "wg0.conf").write_text(WIREGUARD_PROFILE)
    backend = SwitchBackend(config_dir, servers or TWO_SERVERS, fail=fail, active=active)
    killswitch = ScriptedKillSwitch(armed=armed, available=available)
    client = VPNClient({"vpn": {}}, wireguard=backend, openvpn=SwitchBackend(
        tmp_path / "ovpn", []), killswitch=killswitch)
    return client, backend, killswitch


def test_switching_moves_to_the_next_server_and_reports_the_gap(tmp_path):
    client, backend, killswitch = _switch_client(tmp_path, armed=True,
                                                 active="a.example:51820")
    ok, message = client.switch("wg0")
    assert ok, message
    assert backend.up_calls[-1] == "b.example:51820"
    assert "b.example:51820" in message
    assert "was down for" in message
    # It was already armed, so the switch leaves it armed.
    assert killswitch.armed is True


def test_a_switch_holds_the_kill_switch_and_puts_it_back(tmp_path):
    client, backend, killswitch = _switch_client(tmp_path, armed=False,
                                                 active="a.example:51820")
    ok, message = client.switch("wg0")
    assert ok, message
    assert "enable" in killswitch.calls and "disable" in killswitch.calls
    assert killswitch.armed is False
    assert "armed for the switch" in message


def test_a_switch_to_a_dead_server_puts_the_previous_one_back(tmp_path):
    client, backend, killswitch = _switch_client(tmp_path, fail={"b.example:51820"},
                                                 active="a.example:51820")
    ok, message = client.switch("wg0")
    assert not ok
    assert backend.up_calls == ["b.example:51820", "a.example:51820"]
    assert "previous server was put back" in message


def test_a_switch_to_a_named_server_is_honoured(tmp_path):
    client, backend, _killswitch = _switch_client(tmp_path, armed=True,
                                                  active="a.example:51820")
    ok, message = client.switch("wg0", to="b.example")
    assert ok, message
    assert backend.up_calls[-1] == "b.example:51820"


def test_a_switch_that_names_no_such_server_is_refused(tmp_path):
    client, backend, _killswitch = _switch_client(tmp_path, armed=True)
    ok, message = client.switch("wg0", to="nowhere.example")
    assert not ok
    assert "It lists: a.example:51820, b.example:51820" in message
    assert backend.up_calls == []


def test_switching_a_stopped_tunnel_starts_the_first_server(tmp_path):
    client, backend, _killswitch = _switch_client(tmp_path, armed=False)
    ok, message = client.switch("wg0")
    assert ok, message
    assert backend.up_calls == ["a.example:51820"]


def test_a_profile_with_one_server_has_nothing_to_switch_to(tmp_path):
    client, backend, _killswitch = _switch_client(tmp_path, servers=TWO_SERVERS[:1])
    ok, message = client.switch("wg0")
    assert not ok
    assert "one server" in message
    assert backend.up_calls == []


# ------------------------------------------------------- the public IP ------

class _FakeAnswer:
    def __init__(self, body):
        self.body = body.encode("utf-8")

    def read(self, size=None):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def test_the_public_ip_check_is_off_until_it_is_given_an_address():
    client = VPNClient({"vpn": {}})
    ok, message = client.public_ip()
    assert not ok
    assert "vpn.ip_check_url" in message
    assert client.snapshot()["ip_check"] == {"url": "", "enabled": False}


def test_the_public_ip_check_reads_the_address_it_is_answered_with(monkeypatch):
    asked = []

    def fake_urlopen(request, timeout=0):
        asked.append((request.full_url, timeout))
        return _FakeAnswer('{"ip": "198.51.100.7"}\n')

    monkeypatch.setattr("core.vpn.urllib.request.urlopen", fake_urlopen)
    client = VPNClient({"vpn": {"ip_check_url": "https://ip.example/echo"}})
    ok, message = client.public_ip()
    assert ok, message
    assert message == "198.51.100.7"
    assert asked and asked[0][0] == "https://ip.example/echo"
    assert client.snapshot()["ip_check"]["enabled"] is True


def test_an_answer_without_an_address_is_reported_as_such(monkeypatch):
    monkeypatch.setattr("core.vpn.urllib.request.urlopen",
                        lambda request, timeout=0: _FakeAnswer("no address here"))
    client = VPNClient({"vpn": {"ip_check_url": "https://ip.example/echo"}})
    ok, message = client.public_ip()
    assert not ok
    assert "without an IP" in message


def test_the_phone_can_switch_servers_and_ask_for_the_ip(phone):
    headers = _pair(phone)
    status, payload = _request(phone, "POST", "/api/vpn/switch",
                               {"name": "wg0", "to": "b.example"}, headers)
    assert status == 200, payload
    assert phone.fake_vpn.calls[-1] == ("switch", "wg0", "b.example")

    status, payload = _request(phone, "POST", "/api/vpn/ip", {}, headers)
    assert status == 200, payload
    assert phone.fake_vpn.calls[-1] == ("ip",)


def test_the_cli_parser_accepts_every_vpn_action_it_offers():
    from core import cli

    parser = cli.build_parser()
    for action in ("list", "status", "up", "down", "import", "remove",
                   "killswitch", "credentials", "servers", "switch", "ip"):
        parsed = parser.parse_args(["vpn", action, "wg0"])
        assert parsed.action == action
    parsed = parser.parse_args(["vpn", "switch", "wg0", "--server", "b.example"])
    assert parsed.action == "switch" and parsed.server == "b.example"
    parsed = parser.parse_args(["vpn", "up", "wg0", "--server", "b.example"])
    assert parsed.server == "b.example"


def test_an_import_that_cannot_write_says_what_to_do_about_it(tmp_path):
    source = tmp_path / "wg0.conf"
    source.write_text(WIREGUARD_PROFILE, encoding="utf-8")
    locked = tmp_path / "etc"
    locked.mkdir()
    locked.chmod(0o500)
    try:
        ok, message, _name = WireGuard(locked / "wireguard").import_config(source)
    finally:
        locked.chmod(0o700)
    assert not ok
    assert "vpn.wireguard_dir" in message and "administrator" in message


def test_a_failed_switch_with_nothing_connected_does_not_claim_a_block(tmp_path):
    client, backend, _killswitch = _switch_client(tmp_path, fail={"a.example:51820"})
    ok, message = client.switch("wg0")
    assert not ok
    assert "is not blocked by it" in message
    assert "stays blocked" not in message
    # Nothing was up, so there was no previous server to put back.
    assert backend.up_calls == ["a.example:51820"]


# ------------------------------------------- saying what is really happening ---

def test_a_tunnel_that_is_up_with_the_kill_switch_off_is_not_called_protected(tmp_path):
    client, backend, _killswitch = _switch_client(tmp_path, armed=False,
                                                  active="a.example:51820")
    protection = client.snapshot(refresh=True)["protection"]
    assert protection == {"tunnel": "wg0", "armed": False, "protected": False}
    ok, message = client.up("wg0")
    assert ok, message
    assert "out unprotected" in message


def test_a_tunnel_with_the_kill_switch_armed_is_reported_as_protected(tmp_path):
    client, backend, _killswitch = _switch_client(tmp_path, armed=True,
                                                  active="a.example:51820")
    protection = client.snapshot(refresh=True)["protection"]
    assert protection["protected"] is True and protection["armed"] is True


def test_every_tunnel_says_whether_its_driver_is_installed(tmp_path, monkeypatch):
    client, backend, _killswitch = _switch_client(tmp_path, armed=True,
                                                  active="a.example:51820")
    monkeypatch.setattr(backend, "supported", lambda: False)
    monkeypatch.setattr(backend, "reason", lambda: "wg-quick is not installed.")
    entry = client.snapshot(refresh=True)["tunnels"][0]
    assert entry["driver"] is False
    assert entry["driver_reason"] == "wg-quick is not installed."
