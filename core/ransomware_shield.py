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

    # What happened to one folder. "absent" is a fact about the disk and not a
    # failure: a folder that never held a decoy, or never existed, must not turn
    # `tbd canary clean` into an error on a healthy host.
    CANARY_PLANTED = "planted"
    CANARY_REMOVED = "removed"
    CANARY_ABSENT = "absent"
    CANARY_FAILED = "failed"

    # The command lines that own shields on this host: `tbd run`, and the
    # desktop app, which is launched with no arguments at all. There is no pid
    # file for either, so a command line is what a removal can check.
    ENTRY_POINT_NAMES = {"tbd", "tbd.exe", "tbd.py", "tbd.pyw"}
    SHIELD_SUBCOMMANDS = {"run"}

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

    def plant_canaries(self) -> list:
        """Write a decoy into every target folder, and report each folder.

        One dict per folder: {"dir", "path", "status", "error"}, with status
        "planted" or "failed". A folder that could not be written is reported
        rather than dropped: a plant nobody hears about is how a clean came to
        report success it had not earned.
        """
        self.canaries.clear()
        outcomes = []
        for directory in self.target_dirs:
            directory = Path(str(directory)).expanduser()
            canary_path = directory / self.CANARY_NAME
            outcome = self._outcome(directory, canary_path, self.CANARY_PLANTED)
            try:
                directory.mkdir(parents=True, exist_ok=True)
                canary_path.write_bytes(self.CANARY_CONTENT)
                self.canaries[canary_path] = {
                    "hash": self.canary_original_hash,
                    "mtime": canary_path.stat().st_mtime,
                }
            except OSError as exc:
                outcome["status"] = self.CANARY_FAILED
                outcome["error"] = self._describe_os_error(exc)
            outcomes.append(outcome)
        return outcomes

    def remove_canaries(self, dirs: list = None) -> list:
        """Delete the decoy by name from every target folder, whatever planted it.

        This reads no in-memory state on purpose. A decoy left behind by an
        earlier run, or by a `tbd run` that was killed, is in no registry this
        process holds, so the registry cannot decide whether a removal happened.
        The folder list and CANARY_NAME are the only inputs.

        Statuses: "removed", "absent" (there was no decoy to delete), or
        "failed" with the OS text in "error".

        A shield that is running treats a vanished decoy as tampering and writes
        it straight back, so a caller checks running_shield_processes() first.
        `tbd canary clean` refuses while one is up.
        """
        outcomes = []
        for directory in (self.target_dirs if dirs is None else dirs):
            directory = Path(str(directory)).expanduser()
            outcomes.append(self._remove_decoy(directory, directory / self.CANARY_NAME))
        return outcomes

    def clean_canaries(self) -> list:
        """Remove the decoys this process planted, and forget them.

        Only for the shield's own files, whose paths it holds. A decoy from an
        earlier run is in no registry, which is why `tbd canary clean` goes
        through remove_canaries() and not this.
        """
        outcomes = [self._remove_decoy(path.parent, path) for path in list(self.canaries)]
        self.canaries.clear()
        return outcomes

    def _remove_decoy(self, directory: Path, canary_path: Path) -> dict:
        outcome = self._outcome(directory, canary_path, self.CANARY_ABSENT)
        try:
            present = canary_path.exists() or canary_path.is_symlink()
            canary_path.unlink(missing_ok=True)
            outcome["status"] = self.CANARY_REMOVED if present else self.CANARY_ABSENT
        except OSError as exc:
            outcome["status"] = self.CANARY_FAILED
            outcome["error"] = self._describe_os_error(exc)
        return outcome

    @staticmethod
    def _outcome(directory: Path, canary_path: Path, status: str) -> dict:
        return {"dir": str(directory), "path": str(canary_path),
                "status": status, "error": None}

    @staticmethod
    def _describe_os_error(exc: OSError) -> str:
        """Keep the OS text: on Windows a PermissionError here means a locked file."""
        name = type(exc).__name__
        detail = str(exc).strip() or (exc.strerror or "")
        return f"{name}: {detail}" if detail else name

    @classmethod
    def command_owns_shields(cls, cmdline: list) -> bool:
        """Does this command line start something that plants canary decoys?

        `tbd run` and the desktop app (no arguments) do. `tbd scan`,
        `tbd canary clean` and `tbd --version` do not.
        """
        entry = None
        for index, part in enumerate(cmdline):
            if os.path.basename(str(part)).lower() in cls.ENTRY_POINT_NAMES:
                entry = index
                break
        if entry is None:
            return False
        rest = [str(part) for part in cmdline[entry + 1:]]
        positional = [part for part in rest if not part.startswith("-")]
        if positional:
            return positional[0].lower() in cls.SHIELD_SUBCOMMANDS
        # No arguments at all is the desktop app. A bare flag is the headless
        # parser, which prints and exits.
        return not rest

    @classmethod
    def running_shield_processes(cls) -> list:
        """Other processes on this host that are running the canary shield.

        There is no pid file for `tbd run`, and the desktop app's QLockFile is
        Qt's own and says nothing about shields, so command lines are the only
        cross-process signal available. That also means a shield in another
        container or namespace is invisible here.
        """
        found = []
        own_pid = os.getpid()
        for proc in psutil.process_iter(["pid", "name", "cmdline"]):
            try:
                pid = proc.info.get("pid")
                if not pid or pid == own_pid:
                    continue
                cmdline = proc.info.get("cmdline") or []
                if cls.command_owns_shields(cmdline):
                    name = proc.info.get("name") or os.path.basename(str(cmdline[0]))
                    found.append({"pid": pid, "name": name})
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                continue
        return found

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
