"""PySide6 / QML frontend for TBD.

All detection engines stay in Python. QML handles layout so the same interface
scales from a phone-sized window to a large desktop monitor.
"""

import json
import os
import sys
import threading
from datetime import datetime
from pathlib import Path

# Use the lightweight Qt Quick Controls style. Other styles are not bundled.
os.environ.setdefault("QT_QUICK_CONTROLS_STYLE", "Basic")

from PySide6.QtCore import Property, QObject, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import QGuiApplication
from PySide6.QtQml import QQmlApplicationEngine

from core.behavioral_engine import BehavioralEngine
from core.heuristic_scanner import HeuristicScanner
from core.i18n import I18n, STRINGS
from core.live_watch import LiveWatch
from core.network_sentinel import NetworkSentinel
from core.persistence_guard import PersistenceGuard
from core.quarantine import QuarantineManager
from core.ransomware_shield import RansomwareShield
from core.settings_manager import SettingsManager
from core.system_controller import SystemController


class Bridge(QObject):
    alert = Signal(str, str)
    logAdded = Signal(str, str)
    statsChanged = Signal()
    processesChanged = Signal()
    quarantineChanged = Signal()
    scanChanged = Signal()
    settingsChanged = Signal()
    statusChanged = Signal()
    firstRunChanged = Signal()

    def __init__(self):
        super().__init__()
        self.settings_manager = SettingsManager()
        self.config = self.settings_manager.settings
        I18n.set_language(self.config.get("language", "en"))

        self._first_run = not self.settings_manager.CONFIG_FILE.exists()
        self._threats = 0
        self._logs = []
        self._processes = []
        self._quarantine = []
        self._scan_result = {}
        self._verdict_text = self._text("scan_ready", "READY TO SCAN")
        self._verdict_color = "#9099ad"
        self._status_text = self._text("status_secure", "PROTECTION ACTIVE")
        self._status_color = "#51cf66"

        callback = self._on_alert
        auto_kill = bool(self.config.get("auto_kill", True))
        locations = self.config.get("canary_locations", {})
        self.shields = {
            "behavioral": BehavioralEngine(alert_callback=callback, auto_kill=auto_kill),
            "ransomware": RansomwareShield(alert_callback=callback, auto_kill=auto_kill, enabled_locations=locations),
            "network": NetworkSentinel(
                alert_callback=callback,
                auto_terminate=auto_kill,
                block_network=bool(self.config.get("per_process_firewall", True)),
            ),
            "persistence": PersistenceGuard(alert_callback=callback),
        }
        self.live_watch = LiveWatch(
            alert_callback=callback,
            auto_kill=auto_kill,
            enabled_locations=locations,
            sensitivity=self.config.get("sensitivity", "Normal"),
            use_signatures=bool(self.config.get("use_signatures", False)),
        )
        self._log("SENTINEL", "TBD started. All shields are available.")

        self._telemetry_timer = QTimer(self)
        self._telemetry_timer.timeout.connect(self._telemetry)
        self._telemetry_timer.start(2000)
        self._process_timer = QTimer(self)
        self._process_timer.timeout.connect(self.refreshProcesses)
        self._process_timer.start(4000)

    @staticmethod
    def _text(key, fallback=""):
        return I18n.t(key, fallback)

    def _log(self, category, message):
        self._logs.insert(0, f"[{datetime.now():%H:%M:%S}] [{category}] {message}")
        del self._logs[200:]
        self.logAdded.emit(category, message)

    def _on_alert(self, category, message, extra=None):
        self._threats += 1
        self._status_text = self._text("status_threat", "THREAT DETECTED")
        self._status_color = "#ff6b6b"
        self.statsChanged.emit()
        self.statusChanged.emit()
        self.alert.emit(category, message)
        self._log(category, message)

    def _telemetry(self):
        self.statsChanged.emit()

    # ---- Properties exposed to QML -------------------------------------
    @Property(int, notify=statsChanged)
    def threats(self):
        return self._threats

    @Property(int, notify=statsChanged)
    def canaries(self):
        return self.shields["ransomware"].get_canary_count()

    @Property(int, notify=statsChanged)
    def processCount(self):
        return len(self._processes)

    @Property(int, notify=quarantineChanged)
    def quarantined(self):
        return len(self._quarantine)

    @Property(bool, notify=statsChanged)
    def admin(self):
        return SystemController.is_admin()

    @Property(bool, notify=settingsChanged)
    def isRTL(self):
        return I18n.is_rtl()

    @Property(str, notify=statusChanged)
    def statusText(self):
        return self._status_text

    @Property(str, notify=statusChanged)
    def statusColor(self):
        return self._status_color

    @Property(str, constant=True)
    def logoPath(self):
        if getattr(sys, "frozen", False):
            base = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
        else:
            base = Path(__file__).resolve().parent.parent
        logo = base / "assets" / "logo.png"
        return str(logo) if logo.exists() else ""

    @Property(bool, notify=firstRunChanged)
    def firstRun(self):
        return self._first_run

    @Property("QVariantMap", notify=settingsChanged)
    def settings(self):
        return dict(self.config)

    @Property("QVariantMap", notify=settingsChanged)
    def strings(self):
        return dict(STRINGS.get(I18n.get_language(), STRINGS["en"]))

    @Property("QVariantList", notify=logAdded)
    def logs(self):
        return list(self._logs)

    @Property("QVariantList", notify=processesChanged)
    def processes(self):
        return list(self._processes)

    @Property("QVariantList", notify=quarantineChanged)
    def quarantineItems(self):
        return list(self._quarantine)

    @Property(str, notify=scanChanged)
    def scanResult(self):
        result = self._scan_result
        if not result:
            return ""
        lines = [
            f"TARGET:          {result.get('filename', '')} ({result.get('filepath', '')})",
            f"SHA-256:         {result.get('sha256', '')}",
            f"SHANNON ENTROPY: {result.get('overall_entropy', 0)} / 8.0",
            f"WINDOW PEAK:     {result.get('max_window_entropy', 0)} / 8.0",
            f"IS PE BINARY:    {'YES' if result.get('is_pe') else 'NO'}",
            "-" * 75,
        ]
        lines += [f"  [!] {item}" for item in result.get("findings", [])]
        return "\n".join(lines)

    @Property(str, notify=scanChanged)
    def verdictText(self):
        if not self._scan_result:
            return self._verdict_text
        if "error" in self._scan_result:
            return "ERROR"
        return f"VERDICT: {self._scan_result.get('verdict', '')} (Risk: {self._scan_result.get('risk_score', 0)}/100)"

    @Property(str, notify=scanChanged)
    def verdictColor(self):
        return self._verdict_color

    @Property(bool, notify=scanChanged)
    def canQuarantine(self):
        return self._scan_result.get("verdict") in ("MALICIOUS", "SUSPICIOUS")

    # ---- Slots ---------------------------------------------------------
    @Slot()
    def start(self):
        for shield in self.shields.values():
            shield.start()
        self.live_watch.start()
        self.refreshQuarantine()
        self.refreshProcesses()

    @Slot()
    def stopAll(self):
        for shield in self.shields.values():
            shield.stop()
        self.live_watch.stop()

    @Slot(str, bool)
    def setShield(self, name, enabled):
        if name == "live":
            if enabled:
                self.live_watch.start()
            else:
                self.live_watch.stop()
            self._log("SHIELD", f"Live file guard: {'ACTIVE' if enabled else 'SUSPENDED'}")
            self.statsChanged.emit()
            return
        shield = self.shields.get(name)
        if not shield:
            return
        if enabled:
            shield.start()
        else:
            shield.stop()
        self._log("SHIELD", f"{name}: {'ACTIVE' if enabled else 'SUSPENDED'}")
        self.statsChanged.emit()

    @Slot()
    def isolate(self):
        success, message = SystemController.isolate_network()
        if success:
            self._status_text = self._text("status_isolated", "SYSTEM ISOLATED")
            self._status_color = "#ff6b6b"
            self.statusChanged.emit()
        self._log("AIR-GAP" if success else "ERROR", message)

    @Slot()
    def restore(self):
        success, message = SystemController.restore_network()
        if success:
            self._status_text = self._text("status_secure", "PROTECTION ACTIVE")
            self._status_color = "#51cf66"
            self.statusChanged.emit()
        self._log("NETWORK" if success else "ERROR", message)

    @Slot()
    def refreshCanaries(self):
        shield = self.shields["ransomware"]
        shield.plant_canaries()
        self._log("CANARY", f"Decoy canaries re-verified: {shield.get_canary_count()} folder(s).")
        self.statsChanged.emit()

    @Slot(str)
    def scan(self, path):
        if not path or not os.path.isfile(path):
            self._scan_result = {"error": "Target file not found."}
            self.scanChanged.emit()
            return
        self._verdict_text = "SCANNING..."
        self._verdict_color = "#fab005"
        self.scanChanged.emit()

        def worker():
            result = HeuristicScanner.scan_file(
                path, self.config.get("sensitivity", "Normal")
            )
            self._scan_result = result
            verdict = result.get("verdict", "CLEAN")
            self._verdict_color = (
                "#ff6b6b" if verdict == "MALICIOUS"
                else "#fab005" if verdict == "SUSPICIOUS" else "#51cf66"
            )
            self.scanChanged.emit()

        threading.Thread(target=worker, daemon=True).start()

    @Slot()
    def quarantineCurrent(self):
        if not self._scan_result or "filepath" not in self._scan_result:
            return
        path = self._scan_result["filepath"]
        name = f"Heuristic.{self._scan_result['verdict']}.Risk{self._scan_result['risk_score']}"
        success, message = QuarantineManager.quarantine_file(path, name, "Scanner")
        self._log("QUARANTINE" if success else "ERROR", message)
        if success:
            self._scan_result = {}
            self.scanChanged.emit()
            self.refreshQuarantine()

    @Slot()
    def quickScan(self):
        from core.signature_engine import scan_user_folders

        signatures = None
        if not self.config.get("use_signatures", False):
            signatures = {"hashes": [], "patterns": [], "rules": ""}
        report = scan_user_folders(signatures)
        lines = [
            f"Offline quick scan",
            f"Files scanned:  {report.get('scanned', 0)}",
            f"Threats found:  {report.get('threats', 0)}",
            "-" * 75,
        ]
        for item in report.get("results", [])[:50]:
            lines.append(
                f"[{item.get('score', 0)}] {item.get('path', '')}"
            )
            for finding in item.get("findings", []):
                lines.append(f"    {finding}")
        self._scan_result = {
            "filename": "Offline quick scan",
            "filepath": "Desktop, Documents, Downloads",
            "sha256": "-",
            "overall_entropy": 0,
            "max_window_entropy": 0,
            "is_pe": False,
            "verdict": "CLEAN",
            "risk_score": 0,
            "findings": lines,
        }
        self._verdict_color = "#51cf66"
        self.scanChanged.emit()
        self._log("SCANNER", f"Offline quick scan finished: {report.get('threats', 0)} threat(s).")

    @Slot()
    def refreshProcesses(self):
        rows = []
        for proc in psutil_processes():
            try:
                score, _ = self.shields["behavioral"].evaluate_process(proc)
                info = proc.info
                rows.append({
                    "pid": info.get("pid", 0),
                    "name": info.get("name", "N/A"),
                    "cpu": round(info.get("cpu_percent") or 0.0, 1),
                    "score": score,
                })
            except Exception:
                continue
        rows.sort(key=lambda item: item["score"], reverse=True)
        self._processes = rows[:80]
        self.processesChanged.emit()
        self.statsChanged.emit()

    @Slot()
    def refreshQuarantine(self):
        self._quarantine = QuarantineManager.get_all_quarantined()
        self.quarantineChanged.emit()

    @Slot(str)
    def restoreFile(self, threat_id):
        success, message = QuarantineManager.restore_file(threat_id)
        self._log("QUARANTINE" if success else "ERROR", message)
        if success:
            self.refreshQuarantine()

    @Slot(str)
    def deleteFile(self, threat_id):
        success, message = QuarantineManager.delete_quarantined_file(threat_id)
        self._log("QUARANTINE" if success else "ERROR", message)
        if success:
            self.refreshQuarantine()

    @Slot()
    def clearLogs(self):
        self._logs = []
        self.logAdded.emit("LOGS", "cleared")

    def _apply_runtime_settings(self):
        auto_kill = bool(self.config.get("auto_kill", True))
        for key in ("behavioral", "ransomware", "network"):
            shield = self.shields[key]
            if hasattr(shield, "auto_kill"):
                shield.auto_kill = auto_kill
            if hasattr(shield, "auto_terminate"):
                shield.auto_terminate = auto_kill
            if hasattr(shield, "block_network"):
                shield.block_network = bool(self.config.get("per_process_firewall", True))
        was_running = self.shields["ransomware"].is_running
        locations = self.config.get("canary_locations", {})
        self.shields["ransomware"].apply_locations(locations)
        if was_running:
            self.shields["ransomware"].stop()
            self.shields["ransomware"].start()

        live_was_running = self.live_watch.is_running
        self.live_watch.auto_kill = auto_kill
        self.live_watch.sensitivity = self.config.get("sensitivity", "Normal")
        self.live_watch.apply_locations(locations)
        if live_was_running:
            self.live_watch.stop()
            self.live_watch.start()

        I18n.set_language(self.config.get("language", "en"))
        self.statsChanged.emit()

    @Slot(str)
    def saveSettings(self, payload):
        try:
            incoming = json.loads(payload)
            self.config.update(incoming)
        except Exception as exc:
            self._log("ERROR", f"Invalid settings: {exc}")
            return
        self._apply_runtime_settings()
        self.settings_manager.save_settings(self.config)
        ok, detail = self.settings_manager.autostart_status
        if not ok:
            self._log("ERROR", detail)
        self._log("SETTINGS", self._text("settings_saved_msg", "Settings saved."))
        self.settingsChanged.emit()

    @Slot()
    def resetSettings(self):
        self.config = self.settings_manager.reset_to_defaults()
        self._apply_runtime_settings()
        self._log("SETTINGS", self._text("settings_reset_msg", "Settings reset."))
        self.settingsChanged.emit()

    @Slot(str)
    def completeOnboarding(self, payload):
        self.saveSettings(payload)
        self._first_run = False
        self.firstRunChanged.emit()
        self.settingsChanged.emit()


def psutil_processes():
    import psutil
    return psutil.process_iter(["pid", "name", "cpu_percent", "memory_percent"])


def main():
    from core.privilege import ensure_privileges

    if not ensure_privileges():
        return 0

    app = QGuiApplication(sys.argv)
    if getattr(sys, "frozen", False):
        base_dir = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
    else:
        base_dir = Path(__file__).resolve().parent.parent

    engine = QQmlApplicationEngine()
    bridge = Bridge()
    engine.rootContext().setContextProperty("bridge", bridge)
    qml_file = base_dir / "ui" / "qml" / "main.qml"
    engine.load(QUrl.fromLocalFile(str(qml_file)))
    if not engine.rootObjects():
        print(f"Could not load QML: {qml_file}", file=sys.stderr)
        return -1
    bridge.start()
    app.aboutToQuit.connect(bridge.stopAll)
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
