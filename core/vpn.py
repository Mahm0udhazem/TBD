"""The VPN client: one place the interface, the console and the phone ask.

Two transports, one model. WireGuard profiles are driven by wg-quick (or the
Windows tunnel service), OpenVPN profiles by an OpenVPN process TBD starts and
watches. Both answer the same questions - is it up, what is it called, which
interface did it get, which server does it talk to, which DNS did it pin - so
the rest of the program never needs to know which kind a tunnel is.

The kill switch sits on top of whichever tunnel is up, and is built out of the
firewall TBD already controls. TBD is not a VPN service: it connects to a
profile the user supplied, and it says so when it cannot.
"""

from __future__ import annotations

import time
from pathlib import Path

from core.killswitch import KillSwitch
from core.openvpn import OpenVPN
from core.wireguard import WireGuard

CACHE_SECONDS = 2.0


def sniff(path: Path) -> str:
    """Which kind of profile this file is, from what is inside it."""
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix == ".ovpn":
        return "openvpn"
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    lowered = text.lower()
    if "[interface]" in lowered and "privatekey" in lowered:
        return "wireguard"
    if "\nremote " in "\n" + lowered or lowered.startswith("remote "):
        return "openvpn"
    return ""


class VPNClient:
    def __init__(self, settings: dict = None, wireguard: WireGuard = None,
                 openvpn: OpenVPN = None, killswitch: KillSwitch = None):
        settings = settings or {}
        vpn_settings = settings.get("vpn") or {}
        # The two kinds keep their own folder. Sharing one folder would make
        # each backend list the other's profiles, and a .conf is a valid
        # extension for both.
        wireguard_dir = str(vpn_settings.get("wireguard_dir") or "").strip()
        openvpn_dir = str(vpn_settings.get("openvpn_dir") or "").strip()
        self.wireguard = wireguard or WireGuard(wireguard_dir or None)
        self.openvpn = openvpn or OpenVPN(
            openvpn_dir or None,
            binary=str(vpn_settings.get("openvpn_binary") or ""),
        )
        self.killswitch = killswitch or KillSwitch()
        self.auto_killswitch = bool(vpn_settings.get("killswitch_on_connect", False))
        self._cache = None
        self._cache_at = 0.0

    # -- reading ------------------------------------------------------------
    def backends(self) -> dict:
        return {
            "wireguard": {"supported": self.wireguard.supported(),
                          "reason": self.wireguard.reason()},
            "openvpn": {"supported": self.openvpn.supported(),
                        "reason": self.openvpn.reason()},
        }

    def tunnels(self) -> list:
        entries = []
        for backend in (self.wireguard, self.openvpn):
            try:
                entries.extend(backend.snapshot().get("tunnels", []))
            except Exception as exc:  # a broken tunnel must not blank the page
                entries.append({"name": "?", "kind": "unknown", "active": False,
                                "error": type(exc).__name__ + ": " + str(exc),
                                "peers": [], "endpoints": [], "dns": [],
                                "interface": ""})
        return entries

    def find(self, name: str):
        name = str(name or "").strip()
        if not name:
            return None, None
        for kind, backend in (("wireguard", self.wireguard), ("openvpn", self.openvpn)):
            try:
                found = backend.path(name)
            except Exception:
                found = None
            if found is not None and Path(found).exists():
                return kind, backend
        return None, None

    def active(self) -> list:
        return [entry for entry in self.tunnels() if entry.get("active")]

    def snapshot(self, refresh: bool = False) -> dict:
        if (not refresh and self._cache is not None
                and time.monotonic() - self._cache_at < CACHE_SECONDS):
            return dict(self._cache)
        tunnels = self.tunnels()
        running = [entry for entry in tunnels if entry.get("active")]
        backends = self.backends()
        killswitch = self.killswitch.status()
        # DNS is only pinned while a tunnel is up, so only a running tunnel
        # gets to claim a resolver here.
        dns = []
        for tunnel in running:
            for server in tunnel.get("dns", []):
                item = {"server": server, "tunnel": tunnel.get("name", "")}
                if item not in dns:
                    dns.append(item)
        snapshot = {
            "supported": any(item["supported"] for item in backends.values()),
            "reason": " ".join(item["reason"] for item in backends.values()
                               if item["reason"]),
            "backends": backends,
            "tunnels": tunnels,
            "active": running[0].get("name", "") if running else "",
            "killswitch": killswitch,
            "dns": dns,
            "auto_killswitch": self.auto_killswitch,
        }
        self._cache = snapshot
        self._cache_at = time.monotonic()
        return dict(snapshot)

    def _invalidate(self) -> None:
        self._cache = None
        self._cache_at = 0.0

    # -- changing -----------------------------------------------------------
    def up(self, name: str) -> tuple:
        kind, backend = self.find(name)
        if backend is None:
            return False, "No tunnel profile called " + str(name) + "."
        ok, message = backend.up(name)
        self._invalidate()
        if not ok:
            return False, message
        if self.auto_killswitch:
            entry = self._entry(name)
            if entry and entry.get("interface"):
                armed, arm_message, _commands = self.killswitch.enable(entry)
                message += " " + arm_message
                self._invalidate()
            else:
                message += (" The kill switch was not armed: the tunnel did not report "
                            "an interface name.")
        return True, message

    def down(self, name: str) -> tuple:
        kind, backend = self.find(name)
        if backend is None:
            return False, "No tunnel profile called " + str(name) + "."
        ok, message = backend.down(name)
        self._invalidate()
        if ok:
            state = self.killswitch.status()
            if state.get("armed") and state.get("tunnel") in ("", name):
                message += (" The kill switch is still armed, so traffic stays blocked "
                            "until you turn it off: `tbd vpn killswitch off`.")
        return ok, message

    def import_config(self, path: str, kind: str = "auto",
                      overwrite: bool = False) -> tuple:
        source = Path(path).expanduser()
        kind = (kind or "auto").strip().lower()
        if kind in ("", "auto"):
            kind = sniff(source)
        if kind == "wireguard":
            ok, message, name = self.wireguard.import_config(source, overwrite=overwrite)
        elif kind == "openvpn":
            ok, message, name = self.openvpn.import_profile(source, overwrite=overwrite)
        else:
            return False, ("That file is neither a WireGuard profile nor an OpenVPN "
                           "profile. A WireGuard file has [Interface] and PrivateKey; an "
                           "OpenVPN file has a remote line."), ""
        self._invalidate()
        return ok, message, name

    def remove(self, name: str) -> tuple:
        kind, backend = self.find(name)
        if backend is None:
            return False, "No tunnel profile called " + str(name) + "."
        ok, message = backend.remove(name)
        self._invalidate()
        return ok, message

    def credentials(self, name: str, username: str, password: str) -> tuple:
        kind, backend = self.find(name)
        if backend is None:
            return False, "No tunnel profile called " + str(name) + "."
        if kind != "openvpn":
            return False, "Only an OpenVPN profile uses a username and password."
        return self.openvpn.store_credentials(name, username, password)

    def killswitch_set(self, on: bool, tunnel: str = "") -> tuple:
        if not on:
            ok, message, commands = self.killswitch.disable()
            self._invalidate()
            return ok, message
        entry = None
        if tunnel:
            entry = self._entry(tunnel)
            if entry is None:
                return False, "No tunnel profile called " + str(tunnel) + "."
        else:
            running = self.active()
            if not running:
                return False, ("Connect a tunnel first: the kill switch allows the tunnel "
                               "and nothing else, so arming it with no tunnel up would cut "
                               "this host off.")
            entry = running[0]
        if not entry.get("active"):
            return False, "That tunnel is not running, so there is nothing to allow."
        ok, message, commands = self.killswitch.enable(entry)
        self._invalidate()
        return ok, message

    def _entry(self, name: str) -> dict:
        for entry in self.tunnels():
            if entry.get("name") == name:
                return entry
        return None
