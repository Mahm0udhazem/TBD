"""Startup persistence guard.

Windows: Registry Run keys and the Startup folder.
Linux: ~/.config/autostart
macOS: ~/Library/LaunchAgents
"""

import os
import sys
import time
import threading
from pathlib import Path
from typing import Callable, Optional

try:
    import winreg
except ImportError:
    winreg = None


class PersistenceGuard:
    REG_LOCATIONS = []
    if winreg is not None:
        REG_LOCATIONS = [
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run"),
        ]

    OWN_ENTRY_NAMES = {"tbd", "tbd_sentinel", "com.tbd.sentinel"}
    OWN_ENTRY_MARKERS = ("tbd.py", "tbd.exe", "tbd_sentinel")

    def __init__(self, alert_callback: Optional[Callable[[str, str, dict], None]] = None):
        self.alert_callback = alert_callback
        self.is_running = False
        self._thread: Optional[threading.Thread] = None
        self.known_registry_entries = set()
        self.known_startup_files = set()
        self.startup_folder = self._startup_folder()

    @staticmethod
    def _startup_folder() -> Path:
        if os.name == "nt":
            return Path(os.environ.get("APPDATA", "")) / r"Microsoft\Windows\Start Menu\Programs\Startup"
        if sys.platform == "darwin":
            return Path.home() / "Library" / "LaunchAgents"
        return Path(os.environ.get("XDG_CONFIG_HOME", Path.home() / ".config")) / "autostart"

    @staticmethod
    def _is_own_entry(name: str, value: str = "") -> bool:
        lowered_name = name.lower().replace(".desktop", "").replace(".plist", "")
        if lowered_name in PersistenceGuard.OWN_ENTRY_NAMES:
            return True
        lowered_value = value.lower()
        return any(marker in lowered_value for marker in PersistenceGuard.OWN_ENTRY_MARKERS)

    def _get_registry_entries(self) -> set:
        entries = set()
        if winreg is None:
            return entries
        for root, subkey in self.REG_LOCATIONS:
            try:
                with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ) as key:
                    for i in range(winreg.QueryInfoKey(key)[1]):
                        name, val, _ = winreg.EnumValue(key, i)
                        if not self._is_own_entry(name, str(val)):
                            entries.add((subkey, name, str(val)))
            except Exception:
                pass
        return entries

    def _get_startup_files(self) -> set:
        files = set()
        try:
            if self.startup_folder.exists():
                for item in self.startup_folder.iterdir():
                    if item.is_file() and not self._is_own_entry(item.name):
                        files.add(item.name)
        except Exception:
            pass
        return files

    def take_baseline(self):
        self.known_registry_entries = self._get_registry_entries()
        self.known_startup_files = self._get_startup_files()

    def start(self):
        if self.is_running:
            return
        self.take_baseline()
        self.is_running = True
        self._thread = threading.Thread(
            target=self._monitor_loop, daemon=True, name="PersistenceGuardThread"
        )
        self._thread.start()

    def stop(self):
        self.is_running = False

    def _monitor_loop(self):
        while self.is_running:
            try:
                current_reg = self._get_registry_entries()
                for subkey, name, val in current_reg - self.known_registry_entries:
                    self.known_registry_entries.add((subkey, name, val))
                    info = {"location": subkey, "entry_name": name, "command": val}
                    alert_msg = f"UNAUTHORIZED PERSISTENCE INJECTED: Registry Run Key '{name}' -> '{val}'"
                    if self.alert_callback:
                        self.alert_callback("PERSISTENCE_ALERT", alert_msg, info)

                current_files = self._get_startup_files()
                for filename in current_files - self.known_startup_files:
                    self.known_startup_files.add(filename)
                    info = {"location": "Startup Folder", "filename": filename}
                    alert_msg = f"NEW STARTUP DROPPER DETECTED: File '{filename}' dropped into Startup directory!"
                    if self.alert_callback:
                        self.alert_callback("PERSISTENCE_ALERT", alert_msg, info)
            except Exception:
                pass
            time.sleep(2.0)
