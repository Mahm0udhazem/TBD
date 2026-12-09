"""Everything a paired phone may ask this host to do.

The desktop window and the CLI both act on the host through a handful of core
objects. This module gives the phone the same reach by wrapping those same
objects: no shell, no new privilege, and every message is what the core call
actually answered. A route that the core refuses says why.

Two rules are kept here rather than left to the caller:

* Reads return data. Writes return (ok, message, data) and are written to the
  host log with the phone's label, so a change made from a phone is as visible
  on the host as one made at the keyboard.
* Nothing accepts a path or a name that the core call does not itself
  validate, and the phone cannot quarantine a file it did not just scan.
"""

import copy
import os
import threading
import time
from pathlib import Path

MAX_PROCESSES = 120
MAX_LIST = 200

# Settings the phone may change, with the shape each one must have. Anything
# not named here is refused, including the schema number.
SCALAR_SPEC = {
    "auto_kill": ("bool",),
    "per_process_firewall": ("bool",),
    "use_signatures": ("bool",),
    "use_ml_model": ("bool",),
    "lightweight": ("bool",),
    "start_minimized": ("bool",),
    "auto_start": ("bool",),
    "sensitivity": ("choice", ("Normal", "High", "Strict")),
    "language": ("choice", ("en", "ar")),
    "theme": ("choice", ("dark", "light", "system")),
    "poll_seconds": ("number", 0.25, 60.0),
    "telemetry_seconds": ("number", 1.0, 60.0),
}

NESTED_SPEC = {
    "canary_locations": {
        "desktop": ("bool",), "documents": ("bool",),
        "downloads": ("bool",), "pictures": ("bool",),
    },
    "canary_extra_dirs": None,  # a list of absolute paths, handled below
    "brute_force": {
        "enabled": ("bool",),
        "threshold": ("int", 2, 100),
        "window_minutes": ("int", 1, 1440),
        "ban_minutes": ("int", 1, 10080),
    },
    "telegram": {
        "enabled": ("bool",),
        "token": ("secret",),
        "chat_id": ("text", 64),
    },
    "feeds": {
        "enabled": ("bool",),
        "urls": ("urls",),
        "auth_key": ("secret",),
    },
    "panel": {"enabled": ("bool",), "port": ("int", 1, 65535)},
    "mobile": {
        "enabled": ("bool",),
        "port": ("int", 1, 65535),
        "remote_enabled": ("bool",),
        "tls_cert": ("text", 512),
        "tls_key": ("text", 512),
    },
}

SECRET_PATHS = (("telegram", "token"), ("feeds", "auth_key"))


def _coerce(value, spec):
    """Return (ok, value_or_reason). A setting the phone sends is data, so
    every one of them is checked against its declared shape."""
    kind = spec[0]
    if kind == "bool":
        if isinstance(value, bool):
            return True, value
        return False, "must be true or false"
    if kind == "int":
        try:
            number = int(value)
        except (TypeError, ValueError):
            return False, "must be a whole number"
        low, high = spec[1], spec[2]
        if not low <= number <= high:
            return False, f"must be between {low} and {high}"
        return True, number
    if kind == "number":
        try:
            number = float(value)
        except (TypeError, ValueError):
            return False, "must be a number"
        low, high = spec[1], spec[2]
        if not low <= number <= high:
            return False, f"must be between {low} and {high}"
        return True, number
    if kind == "choice":
        allowed = spec[1]
        if value in allowed:
            return True, value
        return False, "must be one of " + ", ".join(allowed)
    if kind in ("text", "secret"):
        if not isinstance(value, str):
            return False, "must be text"
        limit = spec[1] if len(spec) > 1 else 200
        if len(value) > limit:
            return False, f"is longer than {limit} characters"
        return True, value
    if kind == "urls":
        if not isinstance(value, list):
            return False, "must be a list of URLs"
        cleaned = []
        for item in value[:10]:
            text = str(item or "").strip()
            if not text.startswith(("http://", "https://")):
                return False, "every source must start with http:// or https://"
            cleaned.append(text[:300])
        return True, cleaned
    return False, "is not a setting this host knows"


class JobRunner:
    """One long job at a time, with the same shape every time so the phone has
    a single progress screen for a scan, a feed sync, an update or a bench."""

    def __init__(self):
        self._lock = threading.Lock()
        self._job = {"kind": "", "state": "idle", "started": 0.0, "finished": 0.0,
                     "message": "", "ok": False, "data": None}
        self._thread = None

    def running(self) -> bool:
        with self._lock:
            return self._job["state"] == "running"

    def start(self, kind: str, work) -> tuple:
        with self._lock:
            if self._job["state"] == "running":
                return False, f"{self._job['kind']} is still running."
            self._job = {"kind": kind, "state": "running", "started": time.time(),
                         "finished": 0.0, "message": "Working.", "ok": False,
                         "data": None}
        self._thread = threading.Thread(target=self._run, args=(work,), daemon=True,
                                        name="TBDMobileJob")
        self._thread.start()
        return True, "Started."

    def _run(self, work):
        try:
            ok, message, data = work()
        except Exception as exc:  # a job that dies must not leave a spinner
            ok, message, data = False, f"{type(exc).__name__}: {exc}", None
        with self._lock:
            self._job.update({"state": "done" if ok else "failed",
                              "finished": time.time(), "message": message,
                              "ok": bool(ok), "data": data})

    def snapshot(self) -> dict:
        with self._lock:
            job = dict(self._job)
        if job["state"] == "running":
            job["elapsed"] = int(time.time() - job["started"])
        return job


def _exe(process) -> str:
    try:
        return process.exe()
    except Exception:
        return ""


class HostActions:
    """The host, as far as a paired phone can reach it."""

    def __init__(self, firewall=None, guard=None, settings_manager=None, host=None,
                 feeds=None, wireguard=None, vpn=None, log_provider=None,
                 device_store=None, on_event=None, apply_runtime=None):
        self.firewall = firewall
        self.guard = guard
        self.settings_manager = settings_manager
        self.host = host
        self.feeds = feeds
        self.wireguard = wireguard
        # The VPN client the desktop window uses: WireGuard and OpenVPN plus
        # the kill switch. `wireguard` stays for a caller that only has that.
        self.vpn_client = vpn
        self.log_provider = log_provider
        self.device_store = device_store
        self.on_event = on_event
        self.apply_runtime = apply_runtime
        self.jobs = JobRunner()
        self._scan_path = ""
        self._scan_report = {}

    # -- housekeeping -------------------------------------------------------
    def _log(self, category: str, message: str):
        if self.on_event:
            try:
                self.on_event(category, message)
            except Exception:
                pass

    def capabilities(self) -> dict:
        try:
            caps = self.firewall.capabilities() if self.firewall is not None else {}
        except Exception:
            caps = {}
        killswitch = False
        try:
            if self.vpn_client is not None:
                vpn = any(item.get("supported") for item in self.vpn_client.backends().values())
                killswitch = bool(self.vpn_client.killswitch.available())
            else:
                vpn = bool(self.wireguard.supported()) if self.wireguard is not None else False
        except Exception:
            vpn = False
        # The firewall reports what each backend can do as address_rules /
        # port_rules / program_rules.  Nothing it lists is actionable when the
        # backend itself is unavailable, so every one of these is gated on it.
        available = bool(caps.get("available"))
        return {
            "block": available,
            "lift_ban": self.guard is not None,
            "firewall": caps.get("backend", "") or "",
            "detail": caps.get("detail", "") or "",
            "rules": available and bool(caps.get("address_rules") or
                                        caps.get("port_rules") or caps.get("rules")),
            "programs": available and bool(caps.get("program_rules", False)),
            "allow_rules": available and bool(caps.get("allow_rules", False)),
            "shields": self.host is not None,
            "quarantine": True,
            "scan": True,
            "feeds": self.feeds is not None,
            "update": True,
            "canary": bool(self.host is not None and
                           self.host.shields.get("ransomware") is not None),
            "vpn": vpn,
            "vpn_killswitch": killswitch,
            "settings": self.settings_manager is not None,
            "processes": True,
            "isolate": available,
        }

    # -- reads --------------------------------------------------------------
    def network(self) -> dict:
        state = {}
        try:
            state = self.firewall.state() if self.firewall is not None else {}
        except Exception as exc:
            state = {"detail": f"could not be read: {exc}"}
        rules = list(state.get("rules") or [])
        return {
            "backend": state.get("backend", ""),
            "enabled": bool(state.get("enabled")),
            "can_edit": bool(state.get("can_edit")),
            "detail": state.get("detail", ""),
            "rules": rules,
            "programs": [rule for rule in rules if rule.get("program")],
            "addresses": [rule for rule in rules if rule.get("address")],
            "capabilities": self.capabilities(),
        }

    def vpn(self) -> dict:
        if self.vpn_client is not None:
            try:
                return self.vpn_client.snapshot()
            except Exception as exc:
                return {"supported": False, "reason": str(exc), "tunnels": [],
                        "killswitch": {}, "dns": []}
        if self.wireguard is None:
            return {"supported": False, "reason": "WireGuard control is not available here.",
                    "tunnels": [], "config_dir": ""}
        try:
            return self.wireguard.snapshot()
        except Exception as exc:
            return {"supported": False, "reason": str(exc), "tunnels": [], "config_dir": ""}

    def quarantine(self) -> dict:
        from core.quarantine import QuarantineManager

        try:
            items = QuarantineManager.get_all_quarantined()
        except Exception as exc:
            return {"items": [], "count": 0, "error": str(exc)}
        rows = []
        for item in items:
            if not isinstance(item, dict):
                continue
            rows.append({key: item.get(key) for key in (
                "id", "filename", "original_path", "threat_name", "detection_source",
                "timestamp", "file_size", "protection")})
        rows.sort(key=lambda row: str(row.get("timestamp") or ""), reverse=True)
        return {"items": rows[:MAX_LIST], "count": len(rows)}

    def processes(self, limit: int = MAX_PROCESSES) -> dict:
        try:
            import psutil
        except Exception as exc:
            return {"processes": [], "total": 0, "error": str(exc)}
        rows = []
        for process in psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent"]):
            try:
                score = 0
                if self.host is not None:
                    score, _reasons = self.host.evaluate_process(process, quick=True)
                info = process.info
                path = _exe(process)
                rows.append({
                    "pid": info.get("pid", 0),
                    "name": info.get("name", "") or "",
                    "cpu": round(info.get("cpu_percent") or 0.0, 1),
                    "mem": round(info.get("memory_percent") or 0.0, 1),
                    "score": int(score),
                    "path": path,
                    "blocked": bool(self.firewall.is_program_blocked(path))
                    if self.firewall is not None and path else False,
                })
            except Exception:
                continue
        rows.sort(key=lambda row: (-row["score"], -row["cpu"]))
        return {"processes": rows[:limit], "total": len(rows)}

    def shields(self) -> dict:
        if self.host is None:
            return {"available": False, "items": [],
                    "detail": "The shields are not owned by this process."}
        try:
            status = self.host.status()
        except Exception as exc:
            return {"available": False, "items": [], "detail": str(exc)}
        return {"available": True, "items": [{"name": name, "running": bool(running)}
                                             for name, running in status.items()],
                "detail": ""}

    def canary(self) -> dict:
        shield = self.host.shields.get("ransomware") if self.host is not None else None
        if shield is None:
            return {"available": False, "count": 0, "locations": [],
                    "detail": "The canary shield is not running in this process."}
        locations = []
        try:
            locations = [str(path) for path in getattr(shield, "target_dirs", [])]
        except Exception:
            pass
        return {"available": True, "count": self.host.canary_count(),
                "locations": locations, "detail": ""}

    def feeds_status(self) -> dict:
        if self.feeds is None:
            return {"available": False, "detail": "Feeds are not available here."}
        try:
            status = self.feeds.status()
        except Exception as exc:
            return {"available": False, "detail": str(exc)}
        urls = []
        if self.settings_manager is not None:
            urls = list((self.settings_manager.settings.get("feeds") or {}).get("urls") or [])
        return {"available": True, "urls": urls, **status}

    def update(self) -> dict:
        from core import definitions

        try:
            state = definitions.status()
        except Exception as exc:
            return {"installed": False, "error": str(exc)}
        return state

    def settings_view(self) -> dict:
        if self.settings_manager is None:
            return {"available": False, "settings": {}, "secrets_set": {}}
        settings = copy.deepcopy(self.settings_manager.settings)
        secrets_set = {}
        for section, key in SECRET_PATHS:
            value = str((settings.get(section) or {}).get(key) or "")
            secrets_set[f"{section}.{key}"] = bool(value)
            if section in settings and isinstance(settings[section], dict):
                settings[section][key] = ""
        return {"available": True, "settings": settings, "secrets_set": secrets_set}

    def devices(self) -> dict:
        if self.device_store is None:
            return {"devices": [], "count": 0}
        devices = self.device_store.list()
        return {"devices": devices, "count": len(devices)}

    def log(self) -> dict:
        lines = []
        if self.log_provider is not None:
            try:
                lines = list(self.log_provider())[:MAX_LIST]
            except Exception as exc:
                return {"lines": [], "error": str(exc)}
        return {"lines": lines}

    def doctor(self) -> dict:
        from core.diagnostics import summary

        settings = self.settings_manager.settings if self.settings_manager else {}
        return summary(settings, firewall=self.firewall)

    def telegram_test(self) -> tuple:
        from core.telegram import TelegramAlerter

        settings = (self.settings_manager.settings.get("telegram") or {}) \
            if self.settings_manager else {}
        alerter = TelegramAlerter(token=settings.get("token", ""),
                                  chat_id=settings.get("chat_id", ""),
                                  enabled=bool(settings.get("enabled")))
        try:
            ok, message = alerter.test()
        finally:
            alerter.stop()
        return ok, message, None

    def service_unit(self) -> dict:
        from core.cli import SYSTEMD_UNIT

        return {"unit": SYSTEMD_UNIT.format(python="python3",
                                            script="/path/to/TBD.py")}

    # -- firewall -----------------------------------------------------------
    def firewall_add(self, payload: dict) -> tuple:
        if self.firewall is None:
            return False, "No firewall on this host.", None
        payload = payload or {}
        action = str(payload.get("action", "block")).lower()
        direction = str(payload.get("direction", "out")).lower()
        program = str(payload.get("program", "") or "").strip()
        port = str(payload.get("port", "") or "").strip()
        protocol = str(payload.get("protocol", "tcp")).lower()
        address = str(payload.get("address", "") or "").strip()
        label = str(payload.get("label", "") or "").strip()[:60]
        ok, message, commands = self.firewall.add_rule(
            action=action, direction=direction, program=program, port=port,
            protocol=protocol, address=address, label=label)
        command = " ".join(commands[-1]) if commands else ""
        if ok:
            self._log("FIREWALL", f"Rule added from a paired phone: {action} {direction} "
                                  f"{program or port or address}".strip())
        return ok, message, {"command": command}

    def firewall_delete(self, rule_id: str) -> tuple:
        if self.firewall is None:
            return False, "No firewall on this host.", None
        rule_id = str(rule_id or "").strip()
        if not rule_id:
            return False, "No rule id given.", None
        ok, message, commands = self.firewall.delete_rule(rule_id)
        if ok:
            self._log("FIREWALL", f"Rule {rule_id} deleted from a paired phone.")
        return ok, message, {"command": " ".join(commands[0]) if commands else ""}

    def firewall_set_enabled(self, enabled) -> tuple:
        if self.firewall is None:
            return False, "No firewall on this host.", None
        ok, message, commands = self.firewall.set_enabled(bool(enabled))
        if ok:
            self._log("FIREWALL", f"Filtering turned {'on' if enabled else 'off'} "
                                  f"from a paired phone.")
        return ok, message, {"command": " ".join(commands[0]) if commands else ""}

    def program_block(self, path: str) -> tuple:
        if self.firewall is None:
            return False, "No firewall on this host.", None
        path = str(path or "").strip()
        if not path or not os.path.isabs(path):
            return False, "Give the program's full path, as the process list shows it.", None
        ok, message, commands = self.firewall.block_program(path)
        if ok:
            self._log("FIREWALL", f"Program blocked from a paired phone: {path}")
        return ok, message, {"command": " ".join(commands[0]) if commands else ""}

    def program_unblock(self, path: str) -> tuple:
        if self.firewall is None:
            return False, "No firewall on this host.", None
        path = str(path or "").strip()
        if not path or not os.path.isabs(path):
            return False, "Give the program's full path, as the process list shows it.", None
        ok, message = self.firewall.unblock_program(path)
        if ok:
            self._log("FIREWALL", f"Program unblocked from a paired phone: {path}")
        return ok, message, None

    def block(self, address: str) -> tuple:
        from core.firewall import valid_address

        address = (address or "").strip()
        if self.firewall is None:
            return False, "No firewall on this host."
        if not valid_address(address):
            return False, "That is not an IP address or a CIDR block."
        ok, message, _commands = self.firewall.add_rule(
            action="block", direction="in", address=address, label="mobile")
        if ok:
            self._log("FIREWALL", f"Address {address} blocked from a paired phone.")
        return ok, message

    def lift_ban(self, address: str) -> tuple:
        from core.firewall import valid_address

        address = (address or "").strip()
        if self.guard is None:
            return False, "The brute-force guard is not running on this host."
        if not valid_address(address):
            return False, "That is not an IP address."
        ok, message = self.guard.unban(address)
        if ok:
            self._log("UNBAN", f"Ban lifted for {address} from a paired phone.")
        return bool(ok), message

    # -- processes and shields ---------------------------------------------
    def kill_process(self, pid) -> tuple:
        try:
            import psutil
        except Exception as exc:
            return False, str(exc), None
        try:
            pid = int(pid)
        except (TypeError, ValueError):
            return False, "That is not a process id.", None
        if pid <= 0:
            return False, "That is not a process id.", None
        if pid == os.getpid():
            return False, ("That is the process serving this app. Ending it would cut "
                           "the connection and stop the shields."), None
        try:
            process = psutil.Process(pid)
            name = process.name()
            process.kill()
        except Exception as exc:
            return False, f"Could not end PID {pid}: {exc}", None
        self._log("RESPONSE", f"Ended {name} (PID {pid}) at the request of a paired phone.")
        return True, f"Ended {name} (PID {pid}).", None

    def shield_set(self, name: str, enabled) -> tuple:
        if self.host is None:
            return False, "The shields are not owned by this process.", None
        name = str(name or "").strip()
        if name not in self.host.shields:
            return False, "No shield by that name.", None
        if not self.host.set_enabled(name, bool(enabled)):
            return False, "The shield did not change state.", None
        state = "on" if enabled else "off"
        self._log("SHIELD", f"{name}: {state} from a paired phone")
        return True, f"{name} is {state}.", None

    # -- quarantine ---------------------------------------------------------
    def quarantine_restore(self, threat_id: str) -> tuple:
        from core.quarantine import QuarantineManager

        ok, message = QuarantineManager.restore_file(str(threat_id or "").strip())
        self._log("QUARANTINE" if ok else "ERROR", message)
        return ok, message, None

    def quarantine_delete(self, threat_id: str) -> tuple:
        from core.quarantine import QuarantineManager

        ok, message = QuarantineManager.delete_quarantined_file(str(threat_id or "").strip())
        self._log("QUARANTINE" if ok else "ERROR", message)
        return ok, message, None

    def quarantine_scanned(self) -> tuple:
        from core.quarantine import QuarantineManager

        path = self._scan_path
        if not path or not os.path.isfile(path):
            return False, "There is no scanned file to quarantine.", None
        verdict = str(self._scan_report.get("verdict") or "SUSPICIOUS")
        ok, message = QuarantineManager.quarantine_file(
            path, f"Heuristic.{verdict}", "Scanner (phone)")
        if ok:
            self._scan_path = ""
            self._scan_report = {}
        self._log("QUARANTINE" if ok else "ERROR", message)
        return ok, message, None

    # -- canary -------------------------------------------------------------
    def canary_plant(self) -> tuple:
        shield = self.host.shields.get("ransomware") if self.host is not None else None
        if shield is None:
            return False, "The canary shield is not running in this process.", None
        try:
            shield.plant_canaries()
            count = shield.get_canary_count()
        except Exception as exc:
            return False, f"Could not plant canaries: {exc}", None
        self._log("CANARY", f"{count} canary file(s) planted from a paired phone.")
        return True, f"{count} canary file(s) planted.", {"count": count}

    def canary_clean(self) -> tuple:
        shield = self.host.shields.get("ransomware") if self.host is not None else None
        if shield is None:
            return False, "The canary shield is not running in this process.", None
        try:
            shield.clean_canaries()
        except Exception as exc:
            return False, f"Could not remove the canaries: {exc}", None
        self._log("CANARY", "Canary files removed from a paired phone.")
        return True, "Canary files removed.", None

    # -- network isolation --------------------------------------------------
    def isolate(self) -> tuple:
        from core.system_controller import SystemController

        ok, message = SystemController.isolate_network()
        self._log("AIRGAP" if ok else "ERROR", message + " (from a paired phone)")
        return ok, message, None

    def restore_network(self) -> tuple:
        from core.system_controller import SystemController

        ok, message = SystemController.restore_network()
        self._log("NETWORK" if ok else "ERROR", message + " (from a paired phone)")
        return ok, message, None

    # -- vpn ----------------------------------------------------------------
    def vpn_up(self, name: str) -> tuple:
        if self.vpn_client is not None:
            ok, message = self.vpn_client.up(str(name or ""))
            self._log("VPN", f"{name}: {'up' if ok else 'refused'} from a paired phone")
            return ok, message, None
        if self.wireguard is None:
            return False, "Tunnel control is not available here.", None
        ok, message = self.wireguard.up(str(name or ""))
        self._log("VPN", f"{name}: {'up' if ok else 'refused'} from a paired phone")
        return ok, message, None

    def vpn_down(self, name: str) -> tuple:
        if self.vpn_client is not None:
            ok, message = self.vpn_client.down(str(name or ""))
            self._log("VPN", f"{name}: {'down' if ok else 'refused'} from a paired phone")
            return ok, message, None
        if self.wireguard is None:
            return False, "Tunnel control is not available here.", None
        ok, message = self.wireguard.down(str(name or ""))
        self._log("VPN", f"{name}: {'down' if ok else 'refused'} from a paired phone")
        return ok, message, None

    def vpn_switch(self, name: str, to: str = "") -> tuple:
        """Move a tunnel to another server its profile lists."""
        if self.vpn_client is None:
            return False, "Tunnel control is not available here.", None
        ok, message = self.vpn_client.switch(str(name or ""), to=str(to or ""))
        self._log("VPN", f"{name}: switch to {to or 'the next server'} "
                         f"{'done' if ok else 'refused'} from a paired phone")
        return ok, message, None

    def vpn_ip(self) -> tuple:
        """Read the public IP, if the user turned that check on."""
        if self.vpn_client is None:
            return False, "Tunnel control is not available here.", None
        ok, message = self.vpn_client.public_ip()
        self._log("VPN", "public IP " + ("read" if ok else "not read")
                         + " from a paired phone")
        return ok, message, None

    def vpn_killswitch(self, on) -> tuple:
        """Arm or disarm the kill switch. Arming needs a tunnel that is up."""
        if self.vpn_client is None:
            return False, "Tunnel control is not available here.", None
        ok, message = self.vpn_client.killswitch_set(bool(on))
        self._log("VPN", f"kill switch {'on' if on else 'off'}: "
                         f"{'done' if ok else 'refused'} from a paired phone")
        return ok, message, None

    # -- devices ------------------------------------------------------------
    def revoke_device(self, device_id: str) -> tuple:
        if self.device_store is None:
            return False, "This host keeps no device list.", None
        device_id = str(device_id or "").strip()
        if not device_id:
            return False, "No device id given.", None
        ok = self.device_store.revoke(device_id)
        if ok:
            self._log("MOBILE", f"Paired phone {device_id} revoked from a phone.")
        return ok, ("Revoked." if ok else "No paired phone with that id."), None

    # -- settings -----------------------------------------------------------
    def update_settings(self, patch: dict) -> tuple:
        if self.settings_manager is None:
            return False, "Settings are not editable here.", None
        if not isinstance(patch, dict) or not patch:
            return False, "Nothing to change.", None
        current = copy.deepcopy(self.settings_manager.settings)
        applied, refused = [], []

        for key, value in patch.items():
            if key in ("schema", "profile"):
                refused.append(f"{key}: not a setting the phone may change")
                continue
            if key in NESTED_SPEC:
                if not isinstance(value, dict):
                    refused.append(f"{key}: expected an object")
                    continue
                if key == "canary_extra_dirs":
                    if not isinstance(value, list):
                        refused.append("canary_extra_dirs: expected a list of paths")
                        continue
                    dirs = []
                    for item in value[:20]:
                        text = str(item or "").strip()
                        if text and os.path.isabs(text):
                            dirs.append(text[:400])
                    current["canary_extra_dirs"] = dirs
                    applied.append("canary_extra_dirs")
                    continue
                spec = NESTED_SPEC[key] or {}
                section = current.setdefault(key, {})
                for sub, subvalue in value.items():
                    if sub not in spec:
                        refused.append(f"{key}.{sub}: not a setting the phone may change")
                        continue
                    ok, result = _coerce(subvalue, spec[sub])
                    if not ok:
                        refused.append(f"{key}.{sub}: {result}")
                        continue
                    section[sub] = result
                    applied.append(f"{key}.{sub}")
                continue
            spec = SCALAR_SPEC.get(key)
            if spec is None:
                refused.append(f"{key}: not a setting the phone may change")
                continue
            ok, result = _coerce(value, spec)
            if not ok:
                refused.append(f"{key}: {result}")
                continue
            current[key] = result
            applied.append(key)

        if not applied:
            return False, "Nothing in that request could be applied.", {"refused": refused}

        self.settings_manager.settings = current
        if not self.settings_manager.save_settings():
            return False, "The settings file could not be written.", {"refused": refused}

        note = ""
        if self.apply_runtime is not None:
            try:
                note = self.apply_runtime(current) or ""
            except Exception as exc:
                note = f" Saved, but the running shields did not take it: {exc}"
        self._log("SETTINGS", "Changed from a paired phone: " + ", ".join(applied))
        message = f"Saved {len(applied)} setting(s)." + note
        return True, message, {"applied": applied, "refused": refused}

    # -- jobs ---------------------------------------------------------------
    def start_scan(self, path: str = "", quick: bool = False) -> tuple:
        from core.heuristic_scanner import HeuristicScanner

        if self.jobs.running():
            return False, f"{self.jobs.snapshot()['kind']} is still running."
        settings = self.settings_manager.settings if self.settings_manager else {}
        sensitivity = settings.get("sensitivity", "Normal")
        from core.ml import engine as ml_engine

        ml_engine.configure(settings)

        if quick:
            def work():
                from core.signature_engine import scan_user_folders

                signatures = None
                if not settings.get("use_signatures", True):
                    signatures = {"hashes": [], "patterns": [], "rules": ""}
                report = scan_user_folders(signatures)
                results = [{"path": item.get("path", ""), "score": item.get("score", 0)}
                           for item in report.get("results", [])[:50]]
                self._scan_path = ""
                self._scan_report = {}
                return (True,
                        f"Scanned {report.get('scanned', 0)} file(s); "
                        f"{report.get('threats', 0)} hit(s).",
                        {"kind": "quick", "scanned": report.get("scanned", 0),
                         "threats": report.get("threats", 0), "results": results})
            return self.jobs.start("quick scan", work)

        target = Path(str(path or "")).expanduser()
        if not target.exists():
            return False, "That path does not exist on this host."
        if target.is_dir():
            def work():
                from core.signature_engine import load_signatures, scan_path

                signatures = None
                if not settings.get("use_signatures", True):
                    signatures = {"hashes": [], "patterns": [], "rules": ""}
                report = scan_path(target, signatures)
                results = [{"path": item.get("path", ""), "score": item.get("score", 0)}
                           for item in report.get("results", [])[:50]]
                self._scan_path = ""
                self._scan_report = {}
                return (True,
                        f"Scanned {report.get('scanned', 0)} file(s); "
                        f"{report.get('threats', 0)} hit(s).",
                        {"kind": "folder", "path": str(target),
                         "scanned": report.get("scanned", 0),
                         "threats": report.get("threats", 0), "results": results})
            return self.jobs.start("folder scan", work)

        def work():
            report = HeuristicScanner.scan_file(str(target), sensitivity)
            if "error" in report:
                return False, str(report["error"]), None
            self._scan_path = str(target)
            self._scan_report = report
            findings = [str(item) for item in (report.get("findings") or [])][:50]
            return (True, f"{report.get('verdict', 'CLEAN')} at {report.get('risk_score', 0)}/100.",
                    {"kind": "file", "path": str(target),
                     "verdict": report.get("verdict", ""),
                     "score": report.get("risk_score", 0),
                     "sha256": report.get("sha256", ""),
                     "size": report.get("filesize_bytes", 0),
                     "findings": findings})
        return self.jobs.start("file scan", work)

    def start_feed_sync(self) -> tuple:
        if self.feeds is None:
            return False, "Feeds are not available here."
        urls = None
        if self.settings_manager is not None:
            urls = list((self.settings_manager.settings.get("feeds") or {}).get("urls") or []) or None

        def work():
            ok, message, count = self.feeds.sync(urls)
            self._log("FEED", message)
            return ok, message, {"count": count}
        return self.jobs.start("feed sync", work)

    def _bundle_bytes(self, path: str = "", url: str = "") -> bytes:
        import urllib.request

        from core.version import __version__

        if url:
            if not str(url).startswith(("http://", "https://")):
                raise ValueError("The bundle URL must start with http:// or https://.")
            request = urllib.request.Request(str(url), headers={
                "User-Agent": "TBD/" + __version__,
                "Accept": "application/octet-stream",
            })
            with urllib.request.urlopen(request, timeout=60) as response:
                return response.read()
        if not path:
            raise ValueError("Give a bundle path on the host, or a URL.")
        return Path(str(path)).expanduser().read_bytes()

    def start_update_check(self, path: str = "", url: str = "") -> tuple:
        from core import definitions

        def work():
            data = self._bundle_bytes(path, url)
            info = definitions.read_bundle(data)
            return True, "Bundle read. Nothing installed.", info
        return self.jobs.start("update check", work)

    def start_update_apply(self, path: str = "", url: str = "", force: bool = False) -> tuple:
        from core import definitions

        def work():
            data = self._bundle_bytes(path, url)
            result = definitions.install(data, force=bool(force))
            self._log("UPDATE", "Definitions installed from a paired phone.")
            return True, "Installed.", result
        return self.jobs.start("update apply", work)

    def start_update_rollback(self) -> tuple:
        from core import definitions

        def work():
            try:
                result = definitions.rollback()
            except definitions.BundleError as exc:
                return False, f"Refused: {exc}", None
            self._log("UPDATE", "Definitions rolled back from a paired phone.")
            return True, "Rolled back to " + result["rolled_back_to"] + ".", result
        return self.jobs.start("update rollback", work)

    def start_bench(self) -> tuple:
        def work():
            from core import bench

            metrics = bench.run(seconds=5, megabytes=8)
            return True, ("Every threshold held." if metrics.get("ok")
                          else "A threshold was missed."), metrics
        return self.jobs.start("bench", work)
