"""Ransomware canary traps and real-time entropy monitoring."""

import hashlib
import math
import os
import threading
import time
from pathlib import Path
from typing import Callable, Optional

import psutil

try:
    import tbd_core
except ImportError:
    tbd_core = None


class RansomwareShield:
    CANARY_NAME = "!00_tbd_sentinel_decoy.docx"
    CANARY_CONTENT = (
        b"TBD_BEHAVIORAL_CANARY_ACTIVE_INTEGRITY_CHECK_SECURE_DOCUMENT_PAYLOAD_V2" * 50
    )

    SYSTEM_CRITICAL_NAMES = {
        "system", "system idle process", "registry", "smss.exe", "csrss.exe",
        "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
        "svchost.exe", "explorer.exe", "dwm.exe", "taskmgr.exe",
        "spoolsv.exe", "searchindexer.exe", "sihost.exe", "fontdrvhost.exe",
        "memory compression", "audiodg.exe",
    }

    MIN_WRITE_DELTA = 1_000_000

    LOCATION_PATHS = {
        "desktop": Path.home() / "Desktop",
        "documents": Path.home() / "Documents",
        "downloads": Path.home() / "Downloads",
        "pictures": Path.home() / "Pictures",
    }

    def __init__(self, alert_callback: Optional[Callable[[str, str], None]] = None,
                 auto_kill: bool = True, enabled_locations: dict = None,
                 extra_dirs: list = None):
        self.alert_callback = alert_callback
        self.auto_kill = auto_kill
        self.is_running = False
        self._thread: Optional[threading.Thread] = None
        self._io_baseline: dict[int, int] = {}

        self.target_dirs = []
        self.extra_dirs = list(extra_dirs or [])
        # Reading every process's IO counters is the most expensive thing this
        # engine does. Once every two seconds is enough to attribute a write.
        self.io_refresh_seconds = 2.0
        self.apply_locations(enabled_locations)

        self.canaries: dict[Path, dict] = {}
        self.canary_original_hash = hashlib.sha256(self.CANARY_CONTENT).hexdigest()
        self.canary_original_entropy = self.calculate_entropy(self.CANARY_CONTENT)

    def apply_locations(self, enabled_locations: dict = None, extra_dirs: list = None):
        """Choose which folders receive canary decoys."""
        if extra_dirs is not None:
            self.extra_dirs = list(extra_dirs)
        if not enabled_locations:
            enabled_locations = {key: True for key in self.LOCATION_PATHS}
        dirs = [
            path for key, path in self.LOCATION_PATHS.items()
            if enabled_locations.get(key, True)
        ]
        for extra in self.extra_dirs:
            candidate = Path(str(extra)).expanduser()
            if str(candidate) not in {str(item) for item in dirs}:
                dirs.append(candidate)
        self.target_dirs = dirs

    def get_canary_count(self) -> int:
        return len(self.canaries)

    @staticmethod
    def calculate_entropy(data: bytes) -> float:
        if tbd_core is not None:
            return tbd_core.entropy(data)
        if not data:
            return 0.0
        entropy = 0.0
        data_len = len(data)
        freq = {}
        for byte in data:
            freq[byte] = freq.get(byte, 0) + 1
        for count in freq.values():
            probability = count / data_len
            if probability > 0:
                entropy -= probability * math.log2(probability)
        return entropy

    def plant_canaries(self):
        self.canaries.clear()
        for directory in self.target_dirs:
            try:
                directory.mkdir(parents=True, exist_ok=True)
                canary_path = directory / self.CANARY_NAME
                canary_path.write_bytes(self.CANARY_CONTENT)
                self.canaries[canary_path] = {
                    "hash": self.canary_original_hash,
                    "mtime": canary_path.stat().st_mtime,
                }
            except Exception:
                pass

    def clean_canaries(self):
        for canary_path in list(self.canaries.keys()):
            try:
                if canary_path.exists():
                    canary_path.unlink()
            except Exception:
                pass
        self.canaries.clear()

    def _refresh_io_baseline(self):
        snapshot = {}
        for proc in psutil.process_iter(["pid", "io_counters"]):
            try:
                pid = proc.info["pid"]
                io = proc.info.get("io_counters")
                if pid and io:
                    snapshot[pid] = io.write_bytes
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        self._io_baseline = snapshot

    def find_offending_process(self) -> Optional[psutil.Process]:
        current_pid = os.getpid()
        candidates = []
        for proc in psutil.process_iter(["pid", "name", "io_counters"]):
            try:
                pid = proc.info["pid"]
                name = (proc.info["name"] or "").lower()
                if pid == current_pid or pid <= 4 or name in self.SYSTEM_CRITICAL_NAMES:
                    continue
                io = proc.info.get("io_counters")
                if not io:
                    continue
                previous = self._io_baseline.get(pid)
                if previous is None:
                    continue
                delta = io.write_bytes - previous
                if delta > 0:
                    candidates.append((delta, proc))
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue

        if not candidates:
            return None
        delta, proc = max(candidates, key=lambda item: item[0])
        if delta < self.MIN_WRITE_DELTA:
            return None
        return proc

    def start(self):
        if self.is_running:
            return
        self.plant_canaries()
        self._refresh_io_baseline()
        self.is_running = True
        self._thread = threading.Thread(
            target=self._monitor_loop, daemon=True, name="RansomwareShieldThread"
        )
        self._thread.start()

    def stop(self):
        self.is_running = False
        self.clean_canaries()

    def _monitor_loop(self):
        last_io_refresh = 0.0
        while self.is_running:
            try:
                for canary_path, meta in list(self.canaries.items()):
                    if not self.is_running:
                        break

                    if not canary_path.exists():
                        self._trigger_ransomware_alert(
                            canary_path,
                            "Canary file renamed or deleted (extension change detected)!",
                        )
                        try:
                            canary_path.write_bytes(self.CANARY_CONTENT)
                            meta["mtime"] = canary_path.stat().st_mtime
                        except Exception:
                            pass
                        continue

                    current_mtime = canary_path.stat().st_mtime
                    if current_mtime != meta["mtime"]:
                        current_bytes = canary_path.read_bytes()
                        if hashlib.sha256(current_bytes).hexdigest() != meta["hash"]:
                            current_entropy = self.calculate_entropy(current_bytes)
                            detail = (
                                f"Zero-Day Ransomware encryption trap tripped at {canary_path.name}! "
                                f"Original Entropy: {self.canary_original_entropy:.2f} -> "
                                f"Altered Entropy: {current_entropy:.2f}"
                            )
                            self._trigger_ransomware_alert(canary_path, detail)
                            try:
                                canary_path.write_bytes(self.CANARY_CONTENT)
                                meta["mtime"] = canary_path.stat().st_mtime
                            except Exception:
                                pass
            except Exception:
                pass

            now = time.monotonic()
            if now - last_io_refresh >= self.io_refresh_seconds:
                self._refresh_io_baseline()
                last_io_refresh = now
            time.sleep(0.5)

    def _trigger_ransomware_alert(self, canary_path: Path, reason: str):
        offender = self.find_offending_process()
        offender_info = "Unknown process (auto-kill skipped)"
        if offender:
            try:
                offender_info = f"{offender.name()} (PID: {offender.pid})"
                if self.auto_kill:
                    offender.kill()
                    offender_info += " - terminated"
                else:
                    offender_info += " - auto-kill disabled, only logged"
            except Exception:
                offender_info += " - termination failed"
        full_message = (
            f"RANSOMWARE ACTIVITY DETECTED! {reason} | Offending Process: {offender_info}"
        )
        if self.alert_callback:
            self.alert_callback("RANSOMWARE", full_message)
