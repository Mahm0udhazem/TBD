"""Settings persistence and OS autostart integration."""

import json
import os
import sys
from pathlib import Path

try:
    import winreg
except ImportError:
    winreg = None

if os.name != "nt":
    CONFIG_ROOT = Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config"))
else:
    CONFIG_ROOT = Path(os.environ.get("APPDATA", Path.home()))


class SettingsManager:
    CONFIG_DIR = CONFIG_ROOT / "TBD"
    CONFIG_FILE = CONFIG_DIR / "settings.json"
    REG_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"
    APP_NAME = "TBD"

    DEFAULT_SETTINGS = {
        "language": "en",
        "theme": "Dark",
        "auto_start": True,
        "auto_kill": True,
        "per_process_firewall": True,
        "use_signatures": False,
        "sensitivity": "Normal",
        "minimize_to_tray": False,
        "canary_locations": {
            "desktop": True,
            "documents": True,
            "downloads": True,
            "pictures": True,
        },
    }

    def __init__(self):
        self.autostart_status = (True, "")
        self.settings = self.load_settings()

    def load_settings(self) -> dict:
        try:
            self.CONFIG_DIR.mkdir(parents=True, exist_ok=True)
            if self.CONFIG_FILE.exists():
                with open(self.CONFIG_FILE, "r", encoding="utf-8") as handle:
                    data = json.load(handle)
                    merged = dict(self.DEFAULT_SETTINGS)
                    merged.update(data)
                    canary = dict(self.DEFAULT_SETTINGS["canary_locations"])
                    canary.update(data.get("canary_locations", {}))
                    merged["canary_locations"] = canary
                    return merged
        except Exception:
            pass
        return dict(self.DEFAULT_SETTINGS)

    def save_settings(self, new_settings: dict = None) -> bool:
        if new_settings is not None:
            self.settings.update(new_settings)
        try:
            self.CONFIG_DIR.mkdir(parents=True, exist_ok=True)
            with open(self.CONFIG_FILE, "w", encoding="utf-8") as handle:
                json.dump(self.settings, handle, indent=4, ensure_ascii=False)
        except Exception:
            return False

        self.autostart_status = self._sync_auto_start(
            bool(self.settings.get("auto_start", False))
        )
        return True

    def _launch_arguments(self) -> list:
        if getattr(sys, "frozen", False):
            return [sys.executable]
        return [sys.executable, str(Path(__file__).resolve().parent.parent / "TBD.py")]

    def _sync_auto_start(self, enable: bool) -> tuple[bool, str]:
        try:
            if os.name == "nt" and winreg is not None:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.REG_RUN_KEY,
                                    0, winreg.KEY_SET_VALUE) as key:
                    if enable:
                        args = " ".join('"%s"' % a for a in self._launch_arguments())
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
                    args = " ".join('"%s"' % a for a in self._launch_arguments())
                    entry.write_text(
                        "[Desktop Entry]\nType=Application\nName=TBD\nExec="
                        + args
                        + "\nTerminal=false\nCategories=Utility;\n",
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
            return False, f"Could not update autostart: {exc}"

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

    def reset_to_defaults(self) -> dict:
        self.settings = dict(self.DEFAULT_SETTINGS)
        self.save_settings()
        return self.settings
