"""One place that builds and runs the detection engines.

The desktop bridge and the headless CLI both start protection through this
class, so a setting means the same thing in both, and there is only one set of
wiring to keep correct.
"""

import threading
import time

from core.behavioral_engine import BehavioralEngine
from core.live_watch import LiveWatch
from core.network_sentinel import NetworkSentinel
from core.persistence_guard import PersistenceGuard
from core.quarantine import QuarantineManager
from core.ransomware_shield import RansomwareShield

SHIELD_NAMES = ("behavioral", "ransomware", "network", "persistence", "live")


class EngineHost:
    """Owns the shields, their settings and the counters the interface shows."""

    def __init__(self, config: dict = None, on_alert=None):
        self.config = dict(config or {})
        self.on_alert = on_alert
        self.started_at = 0.0
        self.threats = 0
        self._lock = threading.Lock()
        self.shields = {}
        self.build()
        from core.updater import DefinitionsUpdater

        # Definitions arrive on their own. A machine with no network keeps what
        # it has; the updater records that and moves on.
        self.updater = DefinitionsUpdater()

    # -- construction -------------------------------------------------------
    def build(self):
        config = self.config
        # The optional model score is wired here too, so a headless session and
        # the desktop window agree about whether it is on.
        from core.ml import engine as ml_engine

        ml_engine.configure(config)
        auto_kill = bool(config.get("auto_kill", False))
        locations = config.get("canary_locations", {})
        extra = config.get("canary_extra_dirs", []) or []

        self.shields = {
            "behavioral": BehavioralEngine(
                alert_callback=self._alert("BEHAVIOR"), auto_kill=auto_kill
            ),
            "ransomware": RansomwareShield(
                alert_callback=self._alert("RANSOMWARE"),
                auto_kill=auto_kill,
                enabled_locations=locations,
                extra_dirs=extra,
            ),
            "network": NetworkSentinel(
                alert_callback=self._alert("NETWORK"),
                auto_terminate=auto_kill,
                block_network=bool(config.get("per_process_firewall", True)),
                interval=self._interval(1.0),
            ),
            "persistence": PersistenceGuard(alert_callback=self._alert("PERSISTENCE")),
            "live": LiveWatch(
                alert_callback=self._alert("LIVE_GUARD"),
                auto_kill=auto_kill,
                enabled_locations=locations,
                sensitivity=config.get("sensitivity", "Normal"),
                use_signatures=bool(config.get("use_signatures", True)),
            ),
        }

    def _interval(self, base: float) -> float:
        """Poll interval, stretched when lightweight mode is on."""
        poll = float(self.config.get("poll_seconds", 1.0) or 1.0)
        if self.config.get("lightweight"):
            poll *= 2
        return max(0.25, poll * base)

    def _alert(self, category: str):
        def callback(message, detail=None):
            with self._lock:
                self.threats += 1
            if self.on_alert:
                try:
                    self.on_alert(category, message, detail or {})
                except Exception:
                    pass

        return callback

    # -- lifecycle ----------------------------------------------------------
    def start(self, only: tuple = None):
        try:
            self.updater.start()
        except Exception:
            pass
        for name, shield in self.shields.items():
            if only and name not in only:
                continue
            try:
                shield.start()
            except Exception:
                pass
        self.started_at = self.started_at or time.time()

    def stop(self):
        try:
            self.updater.stop()
        except Exception:
            pass
        for shield in self.shields.values():
            try:
                shield.stop()
            except Exception:
                pass
        self.started_at = 0.0

    def set_enabled(self, name: str, enabled: bool) -> bool:
        shield = self.shields.get(name)
        if shield is None:
            return False
        try:
            if enabled:
                shield.start()
            else:
                shield.stop()
            return True
        except Exception:
            return False

    def status(self) -> dict:
        return {
            name: bool(getattr(shield, "is_running", False))
            for name, shield in self.shields.items()
        }

    def apply_config(self, config: dict):
        """Push changed settings into running engines without a restart."""
        previous = self.status()
        self.stop()
        self.config = dict(config or {})
        self.build()
        for name, running in previous.items():
            if running:
                self.set_enabled(name, True)

    # -- counters -----------------------------------------------------------
    def canary_count(self) -> int:
        shield = self.shields.get("ransomware")
        try:
            return shield.get_canary_count()
        except Exception:
            return 0

    def quarantine_count(self) -> int:
        try:
            return len(QuarantineManager.get_all_quarantined())
        except Exception:
            return 0

    def uptime_seconds(self) -> int:
        if not self.started_at:
            return 0
        return int(time.time() - self.started_at)

    def evaluate_process(self, process, quick: bool = True):
        engine = self.shields.get("behavioral")
        if engine is None:
            return 0, []
        try:
            if quick and hasattr(engine, "quick_score"):
                return engine.quick_score(process)
            return engine.evaluate_process(process)
        except Exception:
            return 0, []
