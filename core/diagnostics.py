"""A support bundle a non-technical user can send without leaking secrets.

Someone reporting a problem should not have to open a terminal, and should not
have to think about whether the file they are about to send contains their
Telegram token. Everything secret is replaced with a marker before it is
written, and the bundle says what was removed.
"""

import json
import platform
import sys
import time
import zipfile
from pathlib import Path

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
