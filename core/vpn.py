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

import re
import time
import urllib.request
from pathlib import Path

from core.killswitch import KillSwitch
from core.openvpn import OpenVPN
from core.wireguard import WireGuard

CACHE_SECONDS = 2.0
# How long a switch is allowed to take before the caller is told it is stuck.
SWITCH_DOWN_TIMEOUT = 30.0


def _first_address(text: str) -> str:
    """The first IPv4 or IPv6 address in an answer from an IP echo service."""
    text = text or ""
    match = re.search(r"\b(\d{1,3}(?:\.\d{1,3}){3})\b", text)
    if match:
        return match.group(1)
    match = re.search(r"\b([0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7})\b", text)
    return match.group(1) if match else ""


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
        self.ip_check_url = str(vpn_settings.get("ip_check_url") or "").strip()
        self._cache = None
        self._cache_at = 0.0

    # -- reading ------------------------------------------------------------
    def backends(self) -> dict:
        """What each transport can do here, never raising: a backend that
        cannot even answer must not blank the whole page."""
        rows = {}
        for kind, backend in (("wireguard", self.wireguard), ("openvpn", self.openvpn)):
            try:
                rows[kind] = {"supported": bool(backend.supported()),
                              "reason": str(backend.reason() or "")}
            except Exception as exc:
                rows[kind] = {"supported": False,
                              "reason": type(exc).__name__ + ": " + str(exc)}
        return rows

    def tunnels(self) -> list:
        entries = []
        backends = self.backends()
        for kind, backend in (("wireguard", self.wireguard), ("openvpn", self.openvpn)):
            try:
                found = backend.snapshot().get("tunnels", [])
            except Exception as exc:  # a broken tunnel must not blank the page
                found = [{"name": "?", "kind": "unknown", "active": False,
                          "error": type(exc).__name__ + ": " + str(exc),
                          "peers": [], "endpoints": [], "dns": [], "interface": ""}]
            for entry in found:
                entry = dict(entry)
                entry.setdefault("kind", kind)
                # Whether the driver for this kind is on the host at all, so a
                # Connect button can say why it will not work instead of being
                # clicked and failing.
                entry["driver"] = bool(backends.get(kind, {}).get("supported"))
                entry["driver_reason"] = str(backends.get(kind, {}).get("reason") or "")
                entries.append(entry)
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
            "ip_check": {"url": self.ip_check_url,
                         "enabled": bool(self.ip_check_url)},
            # What a tunnel being up actually means right now. "Connected" on
            # its own is not "protected": without the kill switch a dropped
            # tunnel leaks, and the page has to be able to say so.
            "protection": {
                "tunnel": running[0].get("name", "") if running else "",
                "armed": bool(killswitch.get("armed")),
                "protected": bool(running) and bool(killswitch.get("armed")),
            },
        }
        self._cache = snapshot
        self._cache_at = time.monotonic()
        return dict(snapshot)

    def _invalidate(self) -> None:
        self._cache = None
        self._cache_at = 0.0

    # -- changing -----------------------------------------------------------
    def up(self, name: str, server: str = "") -> tuple:
        kind, backend = self.find(name)
        if backend is None:
            return False, "No tunnel profile called " + str(name) + "."
        ok, message = backend.up(name, server) if server else backend.up(name)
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
        if not self.killswitch.status().get("armed"):
            message += (" The kill switch is off, so if this tunnel drops, traffic goes "
                        "out unprotected.")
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

    def servers(self, name: str) -> tuple:
        """(ok, message, servers). Every server the profile can exit from."""
        kind, backend = self.find(name)
        if backend is None:
            return False, "No tunnel profile called " + str(name) + ".", []
        try:
            rows = backend.servers(name)
        except Exception as exc:
            return False, ("Could not read the servers in " + str(name) + ": "
                           + str(exc)), []
        return True, "", rows

    @staticmethod
    def _pick_server(rows: list, to: str, current: str) -> dict:
        if to:
            for row in rows:
                if to in (row["host"], row["label"]):
                    return row
            return None
        for index, row in enumerate(rows):
            if current and (current == row["host"] or current.startswith(row["label"])):
                return rows[(index + 1) % len(rows)]
        return rows[0]

    @staticmethod
    def _connected_server(entry: dict) -> str:
        for peer in entry.get("peers") or []:
            endpoint = str(peer.get("endpoint") or "")
            if endpoint:
                return endpoint
        return ""

    def switch(self, name: str, to: str = "") -> tuple:
        """Move a tunnel to another of the servers its own profile lists.

        The kill switch is held across the change: the moment between the old
        tunnel going down and the new one coming up is the moment traffic would
        leave unencrypted. If the new server does not come up the old one is put
        back, and if that fails as well the host stays blocked rather than
        falling open. The time the tunnel was down is measured, not guessed.
        """
        kind, backend = self.find(name)
        if backend is None:
            return False, "No tunnel profile called " + str(name) + "."
        ok, message, rows = self.servers(name)
        if not ok:
            return False, message
        if len(rows) < 2:
            return False, ("This profile lists one server, so there is nothing to switch "
                           "to. Import a profile that lists more, or a second profile.")
        running = [entry for entry in self.active() if entry.get("name") == name]
        current = self._connected_server(running[0]) if running else ""
        pick = self._pick_server(rows, str(to or "").strip(), current)
        if pick is None:
            listed = ", ".join(row["label"] for row in rows)
            return False, ("This profile has no server called " + str(to)
                           + ". It lists: " + listed + ".")
        was_armed = bool(self.killswitch.status().get("armed"))
        held = was_armed
        notes = []
        if running and not was_armed and self.killswitch.available():
            armed_ok, _armed_message, _commands = self.killswitch.enable(running[0])
            if armed_ok:
                held = True
                notes.append("The kill switch was armed for the switch and turned off "
                             "again afterwards.")
        started = time.monotonic()
        if running:
            self.down(name)
        up_ok, up_message = self.up(name, server=pick["label"])
        gap = time.monotonic() - started
        if not up_ok:
            if not running:
                # Nothing was connected before, so there is nothing to put back
                # and nothing that could be blocked by the failure.
                if held and not was_armed:
                    self.killswitch.disable()
                    self._invalidate()
                return False, ("Switching " + name + " to " + pick["label"]
                               + " failed: " + up_message
                               + " Nothing was connected before the switch, so this host "
                                 "is not blocked by it.")
            restore = current or rows[0]["label"]
            back_ok, back_message = self.up(name, server=restore)
            if held and not was_armed:
                self.killswitch.disable()
                self._invalidate()
            if back_ok:
                return False, ("Switching " + name + " to " + pick["label"] + " failed: "
                               + up_message + " The previous server was put back. "
                               + back_message)
            if held or was_armed:
                return False, ("Switching " + name + " to " + pick["label"] + " failed: "
                               + up_message + " Putting the previous server back failed "
                               "too, so this host stays blocked until you fix it or turn "
                               "the kill switch off.")
            return False, ("Switching " + name + " to " + pick["label"] + " failed: "
                           + up_message + " Putting the previous server back failed too, "
                           "and the kill switch is not available on this host, so traffic "
                           "is not being blocked.")
        if held and not was_armed:
            self.killswitch.disable()
            self._invalidate()
        if self.auto_killswitch:
            entry = self._entry(name)
            if entry and entry.get("interface") and not self.killswitch.status().get("armed"):
                self.killswitch.enable(entry)
                self._invalidate()
        text = ("Tunnel " + name + " now exits from " + pick["label"]
                + ". It was down for " + ("%.1f" % gap) + " s while it switched.")
        if notes:
            text += " " + " ".join(notes)
        return True, text

    def public_ip(self, timeout: float = 6.0) -> tuple:
        """The address this host appears to come from, through the route in use.

        Off unless the user names an address to ask. One request, only when
        asked for, never on a timer.
        """
        url = str(self.ip_check_url or "").strip()
        if not url:
            return False, ("The public IP check is off. Set vpn.ip_check_url to an address "
                           "that answers with the caller's IP to turn it on.")
        request = urllib.request.Request(url, headers={"User-Agent": "TBD"})
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                text = response.read(200).decode("utf-8", "replace")
        except Exception as exc:
            return False, "Could not read the public IP: " + str(exc)
        address = _first_address(text)
        if not address:
            return False, ("That address answered without an IP in it, so TBD cannot say "
                           "what this host looks like from outside.")
        return True, address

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
