"""Real-time offline file guard.

Uses the native watcher when the Rust core is installed. Without it, a small
polling fallback keeps the feature usable instead of leaving it dead.
"""

import json
import os
import threading
import time
from pathlib import Path

try:
    import tbd_core
except ImportError:
    tbd_core = None

from core.heuristic_scanner import HeuristicScanner
from core.quarantine import QuarantineManager
from core.signature_engine import check_bytes, load_signatures

LOCATION_PATHS = {
    "desktop": Path.home() / "Desktop",
    "documents": Path.home() / "Documents",
    "downloads": Path.home() / "Downloads",
    "pictures": Path.home() / "Pictures",
}

MAX_SCAN_BYTES = 50 * 1024 * 1024
DEBOUNCE_SECONDS = 1.0

# Only types that can actually execute are worth a scan. Watching every text
# file a browser writes is how a file guard turns into a disk heater.
RISKY_EXTENSIONS = {
    ".exe", ".dll", ".sys", ".scr", ".cpl", ".ocx", ".msi", ".com", ".pif",
    ".ps1", ".psm1", ".vbs", ".vbe", ".js", ".jse", ".wsf", ".hta", ".bat",
    ".cmd", ".sh", ".py", ".pl", ".jar", ".lnk", ".docm", ".xlsm", ".pptm",
    ".rtf", ".iso", ".img", ".elf", ".service", ".desktop",
}


class LiveWatch:
    def __init__(self, alert_callback, auto_kill=True, enabled_locations=None,
                 sensitivity="Normal", use_signatures=False):
        self.alert_callback = alert_callback
        self.auto_kill = auto_kill
        self.sensitivity = sensitivity
        self.use_signatures = use_signatures
        self.is_running = False
        self._handle = 0
        self._stop = threading.Event()
        self._thread = None
        self._last_seen = {}
        self.signatures = self._signature_source()
        self.apply_locations(enabled_locations)

    def _signature_source(self):
        if self.use_signatures:
            return load_signatures()
        return {"hashes": [], "patterns": [], "rules": ""}

    def set_use_signatures(self, enabled):
        self.use_signatures = bool(enabled)
        self.signatures = self._signature_source()

    def apply_locations(self, enabled_locations=None):
        if not enabled_locations:
            enabled_locations = {key: True for key in LOCATION_PATHS}
        self.paths = [
            str(path) for key, path in LOCATION_PATHS.items()
            if enabled_locations.get(key, True) and path.exists()
        ]

    def start(self):
        if self.is_running or not self.paths:
            return
        self.is_running = True
        self._stop.clear()
        if tbd_core is not None:
            try:
                self._handle = tbd_core.watch_paths(self.paths, self._on_event)
                return
            except Exception:
                self._handle = 0
        self._thread = threading.Thread(
            target=self._poll_loop, daemon=True, name="LiveWatchFallback"
        )
        self._thread.start()

    def stop(self):
        self.is_running = False
        self._stop.set()
        if self._handle and tbd_core is not None:
            try:
                tbd_core.stop_watcher(self._handle)
            except Exception:
                pass
            self._handle = 0

    def _poll_loop(self):
        previous = {}
        for path in self.paths:
            folder = Path(path)
            for item in folder.rglob("*"):
                if item.is_file():
                    try:
                        previous[str(item)] = item.stat().st_mtime_ns
                    except OSError:
                        pass
        while not self._stop.is_set() and self.is_running:
            time.sleep(1.0)
            current = {}
            for path in self.paths:
                for item in Path(path).rglob("*"):
                    if item.is_file():
                        try:
                            current[str(item)] = item.stat().st_mtime_ns
                        except OSError:
                            pass
            for name, mtime in current.items():
                if previous.get(name) != mtime:
                    self._process(name)
            previous = current

    def _on_event(self, payload):
        try:
            event = json.loads(payload)
        except Exception:
            return
        if event.get("kind") not in ("created", "modified"):
            return
        for path in event.get("paths", []):
            self._process(path)

    def _process(self, path):
        try:
            target = Path(path)
            if not target.is_file():
                return
            suffix = target.suffix.lower()
            if self.sensitivity != "Strict" and suffix not in RISKY_EXTENSIONS:
                return
            if target.stat().st_size > MAX_SCAN_BYTES:
                return
            now = time.monotonic()
            if now - self._last_seen.get(path, 0) < DEBOUNCE_SECONDS:
                return
            self._last_seen[path] = now
            if len(self._last_seen) > 4096:
                self._last_seen.clear()

            # Read once, then hand the same bytes to both checks.
            data = target.read_bytes()
            signature = check_bytes(data, self.signatures)
            scan = HeuristicScanner.scan_bytes(
                data, target.name, self.sensitivity, str(target.resolve())
            )
            malicious = scan.get("verdict") == "MALICIOUS" or bool(signature["findings"])

            if not malicious:
                return

            reasons = list(signature["findings"]) + list(scan.get("findings", []))

            action = "detected"
            if self.auto_kill:
                success, message = QuarantineManager.quarantine_file(
                    str(target), f"LiveGuard.{scan.get('verdict', 'MALICIOUS')}", "LiveGuard"
                )
                action = "quarantined" if success else f"quarantine failed: {message}"

            detail = (
                f"LIVE FILE GUARD: {target.name} ({action}) | "
                f"Risk {scan.get('risk_score', 0)}/100 | " + "; ".join(reasons)
            )
            if self.alert_callback:
                self.alert_callback("LIVE_GUARD", detail)
        except Exception:
            pass
