"""The checks `tbd doctor` runs, in one place, and the support bundle.

The CLI prints the checks and the phone shows the same list, so the two can
never disagree about whether a host can be protected.

Someone reporting a problem should not have to open a terminal, and should not
have to think about whether the file they are about to send contains their
Telegram token. Everything secret is replaced with a marker before it is
written, and the bundle says what was removed.
"""

import json
import platform
import shutil
import socket
import sys
import time
import zipfile
from pathlib import Path

from core.firewall import Firewall, is_root
from core.intrusion import detect_log_source
from core.quarantine import QuarantineManager
from core.version import __version__

SECRET_WORDS = ("token", "secret", "password", "auth_key", "api_key", "key")
KEEP_KEYS = ("key_pinned",)


def _redact(value, path=""):
    if isinstance(value, dict):
        result = {}
        for key, item in value.items():
            lowered = str(key).lower()
            if lowered in KEEP_KEYS:
                result[key] = _redact(item, f"{path}.{key}")
            elif any(word in lowered for word in SECRET_WORDS) and item:
                result[key] = "[removed]"
            else:
                result[key] = _redact(item, f"{path}.{key}")
        return result
    if isinstance(value, (list, tuple)):
        return [_redact(item, path) for item in value]
    return value


def collect(log_path: str = "", log_lines: int = 200) -> dict:
    from core.feeds import Feeds
    from core.quarantine import QuarantineManager
    from core.settings_manager import SettingsManager

    try:
        settings = SettingsManager().settings
    except Exception as exc:
        settings = {"error": str(exc)}
    try:
        quarantined = len(QuarantineManager().get_all_quarantined())
    except Exception:
        quarantined = -1
    try:
        feed_status = Feeds().status()
    except Exception as exc:
        feed_status = {"error": str(exc)}

    tail = []
    if log_path:
        try:
            with open(log_path, "r", encoding="utf-8", errors="replace") as handle:
                tail = handle.read().splitlines()[-log_lines:]
        except OSError as exc:
            tail = [f"could not read {log_path}: {exc}"]

    return {
        "version": __version__,
        "generated_at": time.strftime("%Y-%m-%d %H:%M:%S"),
        "platform": {
            "system": platform.system(),
            "release": platform.release(),
            "machine": platform.machine(),
            "python": sys.version.split()[0],
        },
        "settings": _redact(settings),
        "quarantined_files": quarantined,
        "feeds": _redact(feed_status),
        "log_tail": tail,
        "redacted": "Any setting whose name mentions token, secret, password, "
                    "auth_key or api_key was replaced with [removed].",
    }


def build(path: str, log_path: str = "") -> str:
    payload = collect(log_path=log_path)
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as bundle:
        bundle.writestr("diagnostics.json", json.dumps(payload, indent=2))
        bundle.writestr("summary.txt", _summary(payload))
    return str(target)


def _summary(payload: dict) -> str:
    platform_info = payload["platform"]
    return (
        f"TBD {payload['version']} on {platform_info['system']} "
        f"{platform_info['release']} ({platform_info['machine']})\n"
        f"Python {platform_info['python']}\n"
        f"Quarantined files: {payload['quarantined_files']}\n"
        f"Generated: {payload['generated_at']}\n\n"
        f"{payload['redacted']}\n"
    )


def run_checks(settings: dict, firewall=None) -> list:
    settings = settings or {}
    checks = []

    def add(name: str, status: str, detail: str):
        checks.append({"check": name, "status": status, "detail": detail})

    if sys.version_info >= (3, 9):
        add("python", "pass", sys.version.split()[0])
    else:
        add("python", "fail", f"{sys.version.split()[0]}; TBD needs 3.9 or newer")

    firewall = firewall or Firewall()
    try:
        caps = firewall.capabilities()
    except Exception as exc:
        caps = {"available": False, "detail": f"could not be read: {exc}"}
    if caps.get("available"):
        add("firewall", "pass", f"{caps['backend']} backend")
    else:
        add("firewall", "fail",
            "no backend on this host; per-program blocking and bans are off")

    if is_root():
        add("privileges", "pass", "elevated")
    else:
        add("privileges", "warn",
            "not elevated: bans and firewall changes will be refused")

    if not caps.get("available"):
        add("tbd rules", "info", "skipped: this host has no backend to hold them")
    else:
        try:
            state = firewall.state(refresh=True)
            rules = state.get("rules", [])
            add("tbd rules", "pass", f"{len(rules)} rule(s) in place")
            if rules and not state.get("enabled"):
                add("tbd filtering", "warn", "rules exist but filtering is off")
            elif not rules:
                add("tbd filtering", "info", "no rules yet; nothing is being filtered")
        except Exception as exc:
            add("tbd rules", "warn", f"could not read them: {exc}")

    source = detect_log_source()
    if source["kind"] == "unsupported":
        add("auth log", "warn", source.get("reason") or "not readable")
    else:
        add("auth log", "pass", source.get("label") or source["kind"])

    try:
        items = QuarantineManager.get_all_quarantined()
        add("quarantine", "pass", f"{len(items)} file(s) held")
    except Exception as exc:
        add("quarantine", "fail", f"vault unreadable: {exc}")

    add("settings", "pass",
        f"schema {settings.get('schema', '?')}, profile {settings.get('profile', '?')}")

    port = int((settings.get("panel") or {}).get("port") or 8787)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            probe.bind(("127.0.0.1", port))
        add("panel port", "pass", f"{port} is free")
    except OSError as exc:
        add("panel port", "warn", f"{port} is in use: {exc}")

    try:
        free_gb = shutil.disk_usage(str(Path.home())).free / (1024 ** 3)
        add("disk", "pass" if free_gb > 0.2 else "warn", f"{free_gb:.1f} GB free")
    except Exception as exc:
        add("disk", "warn", f"could not read free space: {exc}")

    try:
        from core.openvpn import OpenVPN
        from core.wireguard import WireGuard

        if WireGuard().supported():
            add("wireguard", "pass",
                "WireGuard for Windows found" if sys.platform == "win32"
                else "wg-quick and wg found")
        else:
            add("wireguard", "warn", "no WireGuard tools; WireGuard tunnels stay off")
        if OpenVPN().supported():
            add("openvpn", "pass", "openvpn found")
        else:
            add("openvpn", "info", "openvpn not installed; OpenVPN profiles cannot connect")
    except Exception as exc:
        add("wireguard", "warn", f"could not check the tunnel drivers: {exc}")

    try:
        from core import definitions

        state = definitions.describe()
        counts = state.get("counts") or {}
        if state.get("source") == "seed":
            add("definitions", "warn",
                f"none downloaded yet; matching the built-in set "
                f"({counts.get('hashes', 0)} hash(es), {counts.get('patterns', 0)} pattern(s))")
        elif state.get("age_days", -1) > 3:
            add("definitions", "warn",
                f"bundle {state.get('version') or '?'} is {state.get('age_days')} day(s) old")
        else:
            add("definitions", "pass",
                f"bundle {state.get('version') or '?'}, {counts.get('hashes', 0)} hash(es)")
    except Exception as exc:
        add("definitions", "warn", f"could not read them: {exc}")

    telegram = settings.get("telegram") or {}
    if telegram.get("enabled") and telegram.get("token") and telegram.get("chat_id"):
        add("telegram", "pass", "configured")
    else:
        add("telegram", "info", "not configured")

    return checks


def summary(settings: dict, firewall=None) -> dict:
    checks = run_checks(settings, firewall=firewall)
    return {
        "ok": not [item for item in checks if item["status"] == "fail"],
        "version": __version__,
        "checks": checks,
    }
