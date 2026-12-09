"""Settings persistence, schema migration and autostart registration."""

import copy
import json
import os
import sys
import tempfile
from pathlib import Path

try:
    import winreg
except ImportError:
    winreg = None

if os.name != "nt":
    CONFIG_ROOT = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
else:
    CONFIG_ROOT = Path(os.environ.get("APPDATA", Path.home()))

SCHEMA = 2

DEFAULT_SETTINGS = {
    "schema": SCHEMA,
    "language": "en",
    "theme": "dark",
    "profile": "desktop",
    "auto_start": True,
    "start_minimized": False,
    # Detect-only is the default. One heuristic false positive used to be able
    # to end a production process on a server; killing is now something the
    # user asks for with --autokill or the switch in Settings.
    "auto_kill": False,
    # Off by default, unlike the detection itself. When the network sentinel sees
    # a script host on a non-standard port it can write a firewall rule for that
    # executable; on a legitimate updater that silently cuts an app off the
    # network, which is the one thing a heuristic should not do unasked. The
    # alert still fires; the block is one switch away.
    "per_process_firewall": False,
    # On by default. A scan that ignores assets/signatures.json cannot catch
    # the one file it already knows by hash, and the bundled set is local,
    # offline and cheap, so there is no cost to a user who never adds to it.
    "use_signatures": True,
    # Off by default. The score is context and nothing else, and it has never
    # run against a real machine's files, so it is switched on by the person
    # who wants it rather than by us. It needs optional dependencies (numpy,
    # LIEF); when they are missing the setting does nothing and says why.
    "use_ml_model": False,
    "sensitivity": "Normal",
    "lightweight": False,
    "poll_seconds": 1.0,
    "telemetry_seconds": 2.0,
    "canary_locations": {
        "desktop": True,
        "documents": True,
        "downloads": True,
        "pictures": True,
    },
    "canary_extra_dirs": [],
    "brute_force": {
        "enabled": True,
        "threshold": 5,
        "window_minutes": 10,
        "ban_minutes": 60,
    },
    "telegram": {
        "enabled": False,
        "token": "",
        "chat_id": "",
    },
    "panel": {
        "enabled": False,
        "port": 8787,
        "token": "",
    },
    "feeds": {
        # On by default, and inert until a source is configured: with no URLs and
        # no abuse.ch key there is nothing to fetch, so a fresh install makes no
        # network request. Configure a source and it keeps itself current.
        "enabled": True,
        "urls": [],
        "last_sync": "",
        "count": 0,
    },
    # The installable app for a phone. Off by default, and remote access is a
    # second switch of its own: pairing a phone does not expose the host to the
    # internet, and exposing it needs a tunnel, https and that second switch.
    "mobile": {
        "enabled": False,
        "port": 8788,
        "remote_enabled": False,
        "tls_cert": "",
        "tls_key": "",
    },
    # The VPN client. TBD connects to profiles the user imported and does not
    # provide a service. The kill switch is off unless the user arms it, and
    # arming it on connect is a choice they make, not a default.
    "vpn": {
        "wireguard_dir": "",
        "openvpn_dir": "",
        "openvpn_binary": "",
        "killswitch_on_connect": False,
        # Off by default: an empty URL means TBD never asks anyone what its
        # public address is. Point it at an address that answers with the
        # caller's IP, on your own host if you prefer.
        "ip_check_url": "",
    },
}

NESTED = ("canary_locations", "brute_force", "telegram", "panel", "feeds", "mobile",
          "vpn")
LEGACY_THEMES = {"Dark": "dark", "Light": "light", "System": "system"}


class SettingsManager:
    CONFIG_DIR = CONFIG_ROOT / "TBD"
    CONFIG_FILE = CONFIG_DIR / "settings.json"
    REG_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
    APP_NAME = "TBD"

    def __init__(self):
        self.autostart_status = (True, "")
        self.settings = self.load_settings()

    # -- loading ------------------------------------------------------------
    def load_settings(self) -> dict:
        try:
            self.CONFIG_DIR.mkdir(parents=True, exist_ok=True)
            if self.CONFIG_FILE.exists():
                with open(self.CONFIG_FILE, "r", encoding="utf-8") as handle:
                    return self._merge(json.load(handle))
        except Exception:
            pass
        return copy.deepcopy(DEFAULT_SETTINGS)

    @staticmethod
    def _merge(data: dict) -> dict:
        """Fill missing keys and migrate the shapes older versions wrote."""
        merged = copy.deepcopy(DEFAULT_SETTINGS)
        if not isinstance(data, dict):
            return merged
        theme = data.get("theme")
        if theme in LEGACY_THEMES:
            data = dict(data)
            data["theme"] = LEGACY_THEMES[theme]
        for key, value in data.items():
            if key in NESTED and isinstance(value, dict):
                nested = copy.deepcopy(DEFAULT_SETTINGS[key])
                nested.update(value)
                merged[key] = nested
            elif key in merged or key not in ("schema",):
                merged[key] = value
        merged["schema"] = SCHEMA
        if merged.get("theme") not in ("dark", "light", "system"):
            merged["theme"] = "dark"
        if merged.get("language") not in ("en", "ar"):
            merged["language"] = "en"
        if merged.get("sensitivity") not in ("Normal", "High", "Strict"):
            merged["sensitivity"] = "Normal"
        return merged

    # -- saving -------------------------------------------------------------
    def save_settings(self, new_settings: dict = None) -> bool:
        if new_settings is not None:
            self.settings.update(new_settings)
        self.settings = self._merge(self.settings)
        try:
            self.CONFIG_DIR.mkdir(parents=True, exist_ok=True)
            handle = tempfile.NamedTemporaryFile(
                "w", encoding="utf-8", dir=str(self.CONFIG_DIR),
                prefix="settings.", suffix=".tmp", delete=False,
            )
            try:
                json.dump(self.settings, handle, indent=2, ensure_ascii=False)
                handle.flush()
                os.fsync(handle.fileno())
            finally:
                handle.close()
            os.replace(handle.name, self.CONFIG_FILE)
        except Exception:
            return False

        self.autostart_status = self._sync_auto_start(
            bool(self.settings.get("auto_start", False))
        )
        return True

    def reset_to_defaults(self) -> dict:
        self.settings = copy.deepcopy(DEFAULT_SETTINGS)
        self.save_settings()
        return self.settings

    # -- autostart ----------------------------------------------------------
    def _launch_arguments(self) -> list:
        if getattr(sys, "frozen", False):
            return [sys.executable]
        return [sys.executable, str(Path(__file__).resolve().parent.parent / "TBD.py")]

    def _sync_auto_start(self, enable: bool) -> tuple:
        try:
            if os.name == "nt" and winreg is not None:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.REG_RUN_KEY,
                                    0, winreg.KEY_SET_VALUE) as key:
                    if enable:
                        args = " ".join('"%s"' % part for part in self._launch_arguments())
                        winreg.SetValueEx(key, self.APP_NAME, 0, winreg.REG_SZ, args)
                    else:
                        try:
                            winreg.DeleteValue(key, self.APP_NAME)
                        except FileNotFoundError:
                            pass
                return True, ""

            if sys.platform == "linux":
                folder = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "autostart"
                folder.mkdir(parents=True, exist_ok=True)
                entry = folder / "TBD.desktop"
                if enable:
                    args = " ".join('"%s"' % part for part in self._launch_arguments())
                    entry.write_text(
                        "[Desktop Entry]\nType=Application\nName=TBD\nExec=" + args
                        + "\nTerminal=false\nCategories=System;Security;\n",
                        encoding="utf-8",
                    )
                else:
                    entry.unlink(missing_ok=True)
                return True, ""

            if sys.platform == "darwin":
                import plistlib

                folder = Path.home() / "Library" / "LaunchAgents"
                folder.mkdir(parents=True, exist_ok=True)
                entry = folder / "com.tbd.sentinel.plist"
                if enable:
                    payload = {
                        "Label": "com.tbd.sentinel",
                        "ProgramArguments": self._launch_arguments(),
                        "RunAtLoad": True,
                    }
                    with open(entry, "wb") as handle:
                        plistlib.dump(payload, handle)
                else:
                    entry.unlink(missing_ok=True)
                return True, ""

            return False, "Autostart is not supported on this platform."
        except Exception as exc:
            return False, "Could not update autostart: " + str(exc)

    def is_registry_autostart_active(self) -> bool:
        try:
            if os.name == "nt" and winreg is not None:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.REG_RUN_KEY,
                                    0, winreg.KEY_READ) as key:
                    return bool(winreg.QueryValueEx(key, self.APP_NAME)[0])
            if sys.platform == "linux":
                folder = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "autostart"
                return (folder / "TBD.desktop").exists()
            if sys.platform == "darwin":
                return (Path.home() / "Library" / "LaunchAgents" / "com.tbd.sentinel.plist").exists()
        except Exception:
            pass
        return False
