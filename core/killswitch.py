"""The VPN kill switch.

A kill switch is a promise about traffic that has nowhere to go: while it is
armed, the host may talk to the tunnel, to loopback, to the address the tunnel
itself connects to, and to a DHCP server. Everything else is dropped. That is
the whole feature, and it is deliberately built out of the firewall TBD already
owns rather than a second firewall of its own:

    Linux    one iptables chain, TBD-KILL, hooked at the top of OUTPUT.
    macOS    one pf anchor, tbd-kill, loaded on its own.
    Windows  the outbound default policy flipped to Block, plus allow rules in
             a group called "TBD Kill Switch".

Three rules of the road are written into the code, because a kill switch that
gets this wrong cuts the user off the internet and looks like a broken machine:

    Nothing is armed without a live tunnel to allow. The tunnel's interface is
    taken from the running tunnel, never guessed from the profile.
    The previous outbound policy is written down before it is changed, so
    disarming puts the machine back the way it was instead of to a guess.
    Every arming is verified after it is applied, and a failed arming is rolled
    back rather than left half done.

`tbd vpn killswitch off` works even when the state file is missing or stale: it
removes whatever this backend could have created, then clears the record.
"""

from __future__ import annotations

import ipaddress
import json
import os
import socket
import tempfile
import threading
from pathlib import Path

GROUP = "TBD Kill Switch"
CHAIN = "TBD-KILL"
ANCHOR = "tbd-kill"
ANCHOR_FILE = Path("/etc/pf.anchors/tbd-kill")
RULE_PREFIX = "TBD-KILL-"


def config_root() -> Path:
    try:
        from core.settings_manager import SettingsManager

        return Path(SettingsManager.CONFIG_DIR)
    except Exception:
        return Path.home() / ".config" / "TBD"


def _is_ip(text: str) -> bool:
    try:
        ipaddress.ip_address(str(text))
        return True
    except ValueError:
        return False


def resolve(host: str, timeout: float = 2.0) -> list:
    """Turn the tunnel's server name into addresses, but never wait long.

    A kill switch is armed while the tunnel is up, so the name is usually
    already resolved; this is only the fallback for a profile that names a
    server the status could not report. A DNS lookup that hangs would hang the
    arming, so it gets its own thread and a deadline.
    """
    host = str(host or "").strip()
    if not host:
        return []
    if _is_ip(host):
        return [host]
    result = []

    def work():
        try:
            for item in socket.getaddrinfo(host, None):
                address = item[4][0]
                if address and address not in result:
                    result.append(address)
        except Exception:
            pass

    thread = threading.Thread(target=work, daemon=True, name="TBDKillResolve")
    thread.start()
    thread.join(timeout)
    return result


def tunnel_endpoints(tunnel: dict) -> list:
    """Every address:port the tunnel needs outbound, resolved once."""
    found = []
    for item in (tunnel or {}).get("endpoints", []) or []:
        host = str(item.get("ip") or item.get("host") or "").strip()
        port = str(item.get("port") or "").strip()
        proto = str(item.get("proto") or "").lower()
        proto = "tcp" if proto.startswith("tcp") else "udp"
        if not host:
            continue
        for address in ([host] if _is_ip(host) else resolve(host)):
            entry = {"ip": address, "port": port or ("51820" if proto == "udp" else ""),
                     "proto": proto}
            if entry not in found:
                found.append(entry)
    return found


class KillSwitch:
    """Arm and disarm the drop-everything-but-the-tunnel rules."""

    def __init__(self, runner=None, backend: str = "", state_path: Path = None):
        from core.firewall import Runner, detect_backend, is_root

        self.runner = runner or Runner()
        self.backend = backend or detect_backend()
        self.state_path = Path(state_path) if state_path else (config_root() / "vpn_killswitch.json")
        self._is_root = is_root

    # -- capability ---------------------------------------------------------
    def available(self) -> bool:
        return self.backend in ("iptables", "pf", "powershell")

    def capabilities(self) -> dict:
        return {
            "available": self.available(),
            "backend": self.backend,
            "can_edit": bool(self._is_root()) or bool(getattr(self.runner, "dry_run", False)),
        }

    # -- state --------------------------------------------------------------
    def record(self) -> dict:
        try:
            data = json.loads(Path(self.state_path).read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def _write_record(self, payload: dict) -> None:
        path = Path(self.state_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        handle = tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=str(path.parent),
                                             prefix="killswitch.", suffix=".tmp",
                                             delete=False)
        try:
            json.dump(payload, handle, indent=2, sort_keys=True)
            handle.flush()
            os.fsync(handle.fileno())
        finally:
            handle.close()
        os.replace(handle.name, path)

    def _clear_record(self) -> None:
        Path(self.state_path).unlink(missing_ok=True)

    def status(self) -> dict:
        record = self.record()
        armed = bool(record.get("armed"))
        verified, detail = self._verify() if self.available() else (False, "No backend.")
        state = {
            "available": self.available(),
            "backend": self.backend,
            "armed": armed,
            "verified": verified,
            "tunnel": record.get("tunnel", ""),
            "interface": record.get("interface", ""),
            "since": record.get("at", ""),
            "detail": detail,
            "can_edit": bool(self._is_root()) or bool(getattr(self.runner, "dry_run", False)),
        }
        if armed and not verified:
            state["detail"] = (detail + " The record says armed but the rules are not in "
                               "place; run `tbd vpn killswitch off`, then arm it again.")
        return state

    # -- plans --------------------------------------------------------------
    def plan(self, tunnel: dict) -> list:
        """The exact commands that arm the switch, in the order they run."""
        tunnel = tunnel or {}
        interface = str(tunnel.get("interface") or "").strip()
        if not interface:
            return []
        endpoints = tunnel_endpoints(tunnel)
        if self.backend == "iptables":
            return self._plan_iptables(interface, endpoints)
        if self.backend == "pf":
            return self._plan_pf(interface, endpoints)
        if self.backend == "powershell":
            return self._plan_windows(interface, endpoints)
        return []

    def removal_plan(self, previous_outbound: str = "") -> list:
        if self.backend == "iptables":
            return [
                ["iptables", "-D", "OUTPUT", "-j", CHAIN],
                ["iptables", "-F", CHAIN],
                ["iptables", "-X", CHAIN],
            ]
        if self.backend == "pf":
            return [["pfctl", "-a", ANCHOR, "-F", "rules"]]
        if self.backend == "powershell":
            previous = (previous_outbound
                        or self.record().get("previous_outbound")
                        or "Allow")
            return [
                ["powershell", "-NoProfile", "-NonInteractive", "-Command",
                 "Remove-NetFirewallRule -Group '" + GROUP + "' -ErrorAction SilentlyContinue; "
                 "'removed'"],
                ["powershell", "-NoProfile", "-NonInteractive", "-Command",
                 "Set-NetFirewallProfile -All -DefaultOutboundAction "
                 + previous + "; 'restored'"],
            ]
        return []

    def _plan_iptables(self, interface: str, endpoints: list) -> list:
        rules = [
            ["iptables", "-N", CHAIN],
            ["iptables", "-F", CHAIN],
            ["iptables", "-A", CHAIN, "-o", "lo", "-j", "ACCEPT"],
            ["iptables", "-A", CHAIN, "-m", "conntrack",
             "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
            ["iptables", "-A", CHAIN, "-o", interface, "-j", "ACCEPT"],
        ]
        for endpoint in endpoints:
            if not endpoint["port"]:
                continue
            rules.append(["iptables", "-A", CHAIN, "-d", endpoint["ip"],
                          "-p", endpoint["proto"], "--dport", endpoint["port"],
                          "-j", "ACCEPT"])
        # A DHCP lease renewal has to get out or the machine loses its address
        # while the tunnel is reconnecting.
        rules.append(["iptables", "-A", CHAIN, "-p", "udp", "--sport", "68",
                      "--dport", "67", "-j", "ACCEPT"])
        rules.append(["iptables", "-A", CHAIN, "-j", "DROP"])
        rules.append(["iptables", "-I", "OUTPUT", "1", "-j", CHAIN])
        return rules

    def _plan_pf(self, interface: str, endpoints: list) -> list:
        lines = [
            "# TBD kill switch: written by `tbd vpn killswitch on`.",
            "block drop out all",
            "pass out quick on lo0 all",
            "pass out quick on " + interface + " all",
        ]
        for endpoint in endpoints:
            if not endpoint["port"]:
                continue
            lines.append("pass out quick inet proto " + endpoint["proto"]
                         + " from any to " + endpoint["ip"]
                         + " port " + endpoint["port"])
        lines.append("pass out quick inet proto udp from any port 68 to any port 67")
        if not getattr(self.runner, "dry_run", False):
            # A dry run must not touch /etc. The file is only written when the
            # anchor is about to be loaded.
            try:
                ANCHOR_FILE.parent.mkdir(parents=True, exist_ok=True)
                ANCHOR_FILE.write_text("\n".join(lines) + "\n", encoding="utf-8")
            except OSError:
                pass
        return [
            ["pfctl", "-a", ANCHOR, "-f", str(ANCHOR_FILE)],
            ["pfctl", "-e"],
        ]

    def _plan_windows(self, interface: str, endpoints: list) -> list:
        commands = [[
            "powershell", "-NoProfile", "-NonInteractive", "-Command",
            "Set-NetFirewallProfile -All -DefaultOutboundAction Block; 'blocked'",
        ]]

        def rule(suffix, parts):
            script = ("New-NetFirewallRule -DisplayName '" + RULE_PREFIX + suffix
                      + "' -Group '" + GROUP + "' -Direction Outbound -Action Allow "
                      + "-Enabled True " + parts + " | Out-Null; 'added'")
            return ["powershell", "-NoProfile", "-NonInteractive", "-Command", script]

        commands.append(rule("loopback", "-RemoteAddress 127.0.0.1,::1"))
        commands.append(rule("tunnel", "-InterfaceAlias '" + interface.replace("'", "''") + "'"))
        for index, endpoint in enumerate(endpoints):
            if not endpoint["port"]:
                continue
            commands.append(rule("endpoint-" + str(index),
                                 "-RemoteAddress " + endpoint["ip"]
                                 + " -Protocol " + endpoint["proto"].upper()
                                 + " -RemotePort " + endpoint["port"]))
        commands.append(rule("dhcp", "-Protocol UDP -LocalPort 68 -RemotePort 67"))
        return commands

    # -- changes ------------------------------------------------------------
    def enable(self, tunnel: dict) -> tuple:
        tunnel = tunnel or {}
        if not self.available():
            return False, "There is no firewall backend on this host to hold a kill switch.", []
        if not self._is_root() and not getattr(self.runner, "dry_run", False):
            return False, "Administrator or root privileges are required for the kill switch.", []
        interface = str(tunnel.get("interface") or "").strip()
        if not interface:
            return False, ("The tunnel did not report its interface name, so the kill switch "
                           "cannot tell tunnel traffic from ordinary traffic. Connect the "
                           "tunnel first."), []
        commands = self.plan(tunnel)
        if not commands:
            return False, "Nothing to apply for this backend.", []

        previous = ""
        if self.backend == "powershell" and not getattr(self.runner, "dry_run", False):
            previous = self._windows_default_outbound()

        for command in commands:
            code, output = self.runner.run(command, timeout=30)
            if code != 0:
                rollback = self._rollback(previous)
                message = output or ("Command failed: " + " ".join(command))
                if rollback:
                    return False, message + " The rules were rolled back.", commands
                return False, (message + " Rolling back also failed. Run "
                               "`tbd vpn killswitch off` and check the firewall by hand."), commands

        record = {
            "armed": True,
            "backend": self.backend,
            "tunnel": tunnel.get("name", ""),
            "interface": interface,
            "endpoints": tunnel_endpoints(tunnel),
            "previous_outbound": previous,
            "commands": commands,
            "at": _now(),
        }
        if not getattr(self.runner, "dry_run", False):
            try:
                self._write_record(record)
            except OSError:
                pass
        verified, detail = self._verify()
        if getattr(self.runner, "dry_run", False):
            return True, "Dry run: " + str(len(commands)) + " command(s) would be run.", commands
        if not verified:
            return True, ("Kill switch armed, but it could not be confirmed: " + detail
                          + " Check `tbd vpn killswitch status`."), commands
        return True, "Kill switch armed on " + interface + ".", commands

    def disable(self) -> tuple:
        if not self.available():
            return False, "There is no firewall backend on this host.", []
        if not self._is_root() and not getattr(self.runner, "dry_run", False):
            return False, "Administrator or root privileges are required for the kill switch.", []
        commands = self.removal_plan()
        problems = []
        for command in commands:
            code, output = self.runner.run(command, timeout=30)
            # Removing a rule that is not there is not a failure: `off` has to
            # work on a host where arming only half happened.
            if code != 0 and "No chain" not in output and "Bad rule" not in output:
                problems.append(output or " ".join(command))
        if not getattr(self.runner, "dry_run", False):
            self._clear_record()
        if problems:
            return False, ("Kill switch removed, but one step complained: "
                           + problems[0]), commands
        return True, "Kill switch off.", commands

    def _rollback(self, previous_outbound: str = "") -> bool:
        ok = True
        for command in self.removal_plan(previous_outbound):
            code, _output = self.runner.run(command, timeout=30)
            if code != 0:
                ok = False
        self._clear_record()
        return ok

    def _windows_default_outbound(self) -> str:
        code, output = self.runner.run([
            "powershell", "-NoProfile", "-NonInteractive", "-Command",
            "Get-NetFirewallProfile | Select-Object Name,"
            "@{n='Action';e={[string]$_.DefaultOutboundAction}} | "
            "ConvertTo-Json -Compress",
        ])
        if code != 0:
            return ""
        try:
            data = json.loads(output or "[]")
        except ValueError:
            return ""
        if isinstance(data, dict):
            data = [data]
        actions = {str(item.get("Action", "")) for item in data if isinstance(item, dict)}
        if actions == {"Block"}:
            return "Block"
        if actions == {"Allow"}:
            return "Allow"
        return ""

    # -- verification -------------------------------------------------------
    def _verify(self) -> tuple:
        if self.backend == "iptables":
            code, output = self.runner.run(["iptables", "-C", "OUTPUT", "-j", CHAIN])
            if code == 0:
                return True, "OUTPUT jumps to " + CHAIN + "."
            return False, "OUTPUT does not jump to " + CHAIN + "."
        if self.backend == "pf":
            code, output = self.runner.run(["pfctl", "-a", ANCHOR, "-sr"])
            if code == 0 and "block drop out all" in (output or ""):
                return True, "The " + ANCHOR + " anchor is loaded."
            return False, "The " + ANCHOR + " anchor is empty."
        if self.backend == "powershell":
            code, output = self.runner.run([
                "powershell", "-NoProfile", "-NonInteractive", "-Command",
                "(Get-NetFirewallRule -Group '" + GROUP + "' -ErrorAction SilentlyContinue | "
                "Measure-Object).Count",
            ])
            if code == 0 and str(output).strip().isdigit() and int(str(output).strip()) > 0:
                return True, str(output).strip() + " rule(s) in the " + GROUP + " group."
            return False, "No rules in the " + GROUP + " group."
        return False, "No firewall backend on this host."


def _now() -> str:
    import time

    return time.strftime("%Y-%m-%d %H:%M:%S")
