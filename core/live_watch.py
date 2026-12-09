"""Real-time offline file guard.

Three ways to notice a changed file, in order of preference:

1. The native watcher in the Rust core (inotify, ReadDirectoryChangesW,
   FSEvents), when the native wheel is installed.
2. `watchdog`, if the package is present, which uses the same OS facilities.
3. A polling sweep, kept only as a documented fallback and run every 30
   seconds rather than every second.

The old fallback walked every file in four folders once a second and kept every
path in a dict. On a home directory with 20,000 files that measured about 16%
of one core, continuously, on the 512 MB machines this tool is meant for.
"""

import json
import os
import queue
import threading
import time
from pathlib import Path

try:
    import tbd_core
except ImportError:
    tbd_core = None

try:
    from watchdog.events import FileSystemEventHandler
    from watchdog.observers import Observer
except Exception:  # the fallback exists so the guard is never dead
    FileSystemEventHandler = None
    Observer = None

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
POLL_SECONDS = 30.0
MAX_TRACKED_FILES = 50_000
EVENT_QUEUE_SIZE = 512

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
                 sensitivity="Normal", use_signatures=True):
        self.alert_callback = alert_callback
        self.auto_kill = auto_kill
        self.sensitivity = sensitivity
        self.use_signatures = use_signatures
        self.is_running = False
        self._handle = 0
        self._stop = threading.Event()
        self._thread = None
        self._last_seen = {}
        self.mode = "stopped"
        self._queue = queue.Queue(maxsize=EVENT_QUEUE_SIZE)
        self._observer = None
        self._queue_thread = None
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
                self.mode = "native"
                return
            except Exception:
                self._handle = 0
        if self._start_watchdog():
            self.mode = "watchdog"
            return
        self.mode = "polling"
        self._thread = threading.Thread(
            target=self._poll_loop, daemon=True, name="LiveWatchFallback"
        )
        self._thread.start()

    # -- watcher backends ---------------------------------------------------
    def _start_watchdog(self) -> bool:
        if Observer is None or FileSystemEventHandler is None:
            return False
        watcher = self

        class Handler(FileSystemEventHandler):
            def on_created(self, event):
                watcher._enqueue(event)

            def on_modified(self, event):
                watcher._enqueue(event)

            def on_moved(self, event):
                if getattr(event, "dest_path", ""):
                    watcher._queue_put(event.dest_path)

        try:
            observer = Observer()
            for path in self.paths:
                observer.schedule(Handler(), path, recursive=True)
            observer.daemon = True
            observer.start()
        except Exception:
            return False
        self._observer = observer
        self._queue_thread = threading.Thread(
            target=self._drain_queue, daemon=True, name="LiveWatchQueue")
        self._queue_thread.start()
        return True

    def _enqueue(self, event):
        if getattr(event, "is_directory", False):
            return
        self._queue_put(event.src_path)

    def _queue_put(self, path):
        """Bounded on purpose: a folder dump must not become a memory leak."""
        try:
            self._queue.put_nowait(path)
            return
        except queue.Full:
            pass
        try:
            self._queue.get_nowait()
        except queue.Empty:
            pass
        try:
            self._queue.put_nowait(path)
        except queue.Full:
            pass

    def _drain_queue(self):
        while not self._stop.is_set() and self.is_running:
            try:
                path = self._queue.get(timeout=0.5)
            except queue.Empty:
                continue
            self._process(path)

    def stop(self):
        self.is_running = False
        self._stop.set()
        if self._observer is not None:
            try:
                self._observer.stop()
            except Exception:
                pass
            self._observer = None
        if self._handle and tbd_core is not None:
            try:
                tbd_core.stop_watcher(self._handle)
            except Exception:
                pass
            self._handle = 0

    def _walk_files(self):
        """Yield directory entries lazily, so a big tree never lands in RAM."""
        stack = list(self.paths)
        seen = 0
        while stack:
            current = stack.pop()
            try:
                with os.scandir(current) as entries:
                    for entry in entries:
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(entry.path)
                            elif entry.is_file(follow_symlinks=False):
                                yield entry
                                seen += 1
                        except OSError:
                            continue
            except OSError:
                continue
            if seen >= MAX_TRACKED_FILES:
                return

    def _poll_loop(self):
        previous = {}
        primed = False
        while not self._stop.is_set() and self.is_running:
            current = {}
            for entry in self._walk_files():
                try:
                    current[entry.path] = entry.stat(follow_symlinks=False).st_mtime_ns
                except OSError:
                    continue
            if primed:
                for name, mtime in current.items():
                    if previous.get(name) != mtime:
                        self._process(name)
            previous = current
            primed = True
            self._stop.wait(POLL_SECONDS)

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
            # Same evidence and the same rule as `tbd scan`, so a file cannot
            # be quarantined here for something a scan would call clean.
            signals = {name: list(details)
                       for name, details in (scan.get("signals") or {}).items()}
            for finding in signature.get("findings", []):
                if finding.startswith("Known malicious"):
                    signals.setdefault("hash", []).append(finding)
                elif finding.startswith("Signature pattern matched"):
                    signals.setdefault("signature_pattern", []).append(finding)
            score, categories, evidence = HeuristicScanner.score_signals(signals)
            malicious = HeuristicScanner.verdict_for(
                score, categories, signals, self.sensitivity) == "MALICIOUS"

            # The guard gets the same rule set as `tbd scan`. The ruleset is
            # compiled once per process, so this costs a match, not a compile.
            try:
                from core import yara_engine
                yara_hits = yara_engine.match_bytes(data, target.name, str(target))
            except Exception:
                yara_hits = []
            strong_yara = False
            for hit in yara_hits:
                line = f"YARA rule {hit['rule']}"
                if hit["author"]:
                    line += f" by {hit['author']}"
                if hit["description"]:
                    line += f": {hit['description']}"
                evidence = list(evidence) + [line]
                if hit["level"] == "MALICIOUS":
                    malicious = True
                    score = max(score, 90)
                    # A guard that deletes files needs more than a rule that
                    # might be generic. Family rules and named detections
                    # qualify; broad SUSP_/gen_ style rules only alert.
                    if not hit["rule"].lower().startswith(("susp_", "gen_", "generic", "hktl_", "apt_")):
                        strong_yara = True

            if not malicious:
                return

            reasons = evidence

            action = "detected"
            may_act = bool(signals.get("hash")) or strong_yara
            if self.auto_kill and may_act:
                success, message = QuarantineManager.quarantine_file(
                    str(target), f"LiveGuard.{scan.get('verdict', 'MALICIOUS')}", "LiveGuard"
                )
                action = "quarantined" if success else f"quarantine failed: {message}"

            detail = (
                f"LIVE FILE GUARD: {target.name} ({action}) | "
                f"Risk {score}/100 | " + "; ".join(reasons)
            )
            if self.alert_callback:
                self.alert_callback("LIVE_GUARD", detail)
        except Exception:
            pass
