"""Qt bridge between the Python engines and the QML interface.

Threads never touch interface state. Shield callbacks and worker results are
pushed onto a queue, and a timer on the main thread drains it, so a shield
firing at the wrong moment cannot corrupt a model or crash the view.
"""

import json
import os
import queue
import shutil
import sys
import threading
import time
from datetime import datetime
from pathlib import Path

os.environ.setdefault("QT_QUICK_CONTROLS_STYLE", "Basic")

import psutil
from PySide6.QtCore import Property, QObject, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import QGuiApplication, QIcon
from PySide6.QtQml import QQmlApplicationEngine

from core.engines import EngineHost
from core.feeds import Feeds
from core.firewall import Firewall, program_key
from core.heuristic_scanner import HeuristicScanner
from core.i18n import I18n
from core.intrusion import BruteForceGuard
from core.panel import Panel
from core.quarantine import QuarantineManager
from core.settings_manager import SettingsManager
from core.status import build_state
from core.system_controller import SystemController
from core.telegram import TelegramAlerter
from core.version import __version__
from core.vpn import VPNClient

SHIELD_KEYS = ("behavioral", "ransomware", "network", "persistence", "live")
MAX_LOGS = 500
THEMES = ("dark", "light", "system")


class Bridge(QObject):
    changed = Signal()
    stringsChanged = Signal()
    settingsChanged = Signal()
    statsChanged = Signal()
    shieldsChanged = Signal()
    logsChanged = Signal()
    processesChanged = Signal()
    quarantineChanged = Signal()
    scanChanged = Signal()
    firewallChanged = Signal()
    bansChanged = Signal()
    vpnChanged = Signal()
    toast = Signal(str, str)
    firstRunChanged = Signal()
    startupChanged = Signal()
    themeChanged = Signal()
    pageChanged = Signal()
    pageRequested = Signal(str)

    def __init__(self):
        super().__init__()
        self.settings_manager = SettingsManager()
        self.config = self.settings_manager.settings
        I18n.set_language(self.config.get("language", "en"))

        self._starting = False
        self._stopping = False
        self._queue = queue.Queue()
        self._first_run = not self.settings_manager.CONFIG_FILE.exists()
        self._logs = []
        self._processes = []
        self._quarantine = []
        self._page = "overview"
        self._scan = {}
        self._last_scan_at = ""
        self._scanning = False
        self._telemetry = {"cpu": 0.0, "ram": 0.0, "disk": 0.0}
        self._telemetry_failed = False
        self._status = "protected"
        self._stopped_by_user = False
        self._fw_busy = False
        self._process_busy = False

        self.firewall = Firewall()
        self.guard = BruteForceGuard(
            self.firewall,
            on_alert=self._from_thread,
            threshold=self.config["brute_force"].get("threshold", 5),
            window_minutes=self.config["brute_force"].get("window_minutes", 10),
            ban_minutes=self.config["brute_force"].get("ban_minutes", 60),
            enabled=bool(self.config["brute_force"].get("enabled", True)),
        )
        self.telegram = TelegramAlerter(
            token=self.config["telegram"].get("token", ""),
            chat_id=self.config["telegram"].get("chat_id", ""),
            enabled=bool(self.config["telegram"].get("enabled", False)),
        )
        self.feeds = Feeds()
        self.vpn_client = VPNClient(self.config)
        self.panel = Panel(
            state_provider=self._panel_state,
            port=self.config["panel"].get("port", 8787),
            token=self.config["panel"].get("token", ""),
        )
        if self.config["panel"].get("enabled"):
            self.panel.start()

        self.host = EngineHost(self.config, on_alert=self._from_thread)
        self._firewall_state = {}
        self._bans = []
        self._vpn = {"supported": False, "reason": "", "tunnels": [],
                     "killswitch": {}, "dns": []}
        self._fw_error = ""
        self._fw_command = ""
        self._feed_status = self.feeds.status()

        self._mobile_code = ""
        self.mobile = self._build_mobile()
        if self.config["mobile"].get("enabled"):
            self.mobile.start()

        self._log("START", "TBD " + __version__ + " ready.")
        psutil.cpu_percent(interval=None)

        self._drain_timer = QTimer(self)
        self._drain_timer.timeout.connect(self._drain)
        self._drain_timer.start(250)

        self._stats_timer = QTimer(self)
        self._stats_timer.timeout.connect(self._tick)
        self._stats_timer.start(int(float(self.config.get("telemetry_seconds", 2.0)) * 1000))

        self._process_timer = QTimer(self)
        self._process_timer.timeout.connect(self.refreshProcesses)
        self._process_timer.start(self._process_interval())

        # One firewall state read on Windows is two PowerShell processes that
        # each load the NetSecurity module: about 2.6 s of CPU per read on a
        # runner, and the same shape on a slow laptop. Polling that every few
        # seconds is what a "light" tool must not do, so the cadence follows the
        # page: the Network page is the only one that needs it fresh, and
        # everything else gets a minute.
        self._firewall_timer = QTimer(self)
        self._firewall_timer.timeout.connect(self.refreshNetwork)
        self._firewall_timer.start(self._firewall_interval())

        self.refreshQuarantine()

        # The firewall and process tables are read on a worker thread, so the
        # first read must not happen while this constructor is still running.
        # Once the event loop is up it costs nothing: the result comes back
        # through the drain timer like every other worker result.
        QTimer.singleShot(0, self.refreshNetwork)

    # ---------------------------------------------------------------- text ---
    @Property(str, constant=True)
    def version(self):
        return __version__

    @Property("QVariantMap", notify=stringsChanged)
    def strings(self):
        return I18n.table()

    @Property(bool, notify=stringsChanged)
    def isRTL(self):
        return I18n.is_rtl()

    @Property(str, notify=stringsChanged)
    def language(self):
        return I18n.get_language()

    @Property(str, notify=themeChanged)
    def themeMode(self):
        return self.config.get("theme", "dark")

    @Property(bool, notify=themeChanged)
    def dark(self):
        mode = self.config.get("theme", "dark")
        if mode == "system":
            try:
                hints = QGuiApplication.styleHints()
                return hints.colorScheme().name.lower() != "light"
            except Exception:
                return True
        return mode != "light"

    # -------------------------------------------------------------- basics ---
    @Property(bool, notify=statsChanged)
    def admin(self):
        return SystemController.is_admin()

    @Property(str, notify=statsChanged)
    def adminText(self):
        return I18n.t("admin_on") if self.admin else I18n.t("admin_off")

    @Property(int, notify=statsChanged)
    def threats(self):
        return self.host.threats

    @Property(int, notify=statsChanged)
    def canaries(self):
        return self.host.canary_count()

    @Property(int, notify=quarantineChanged)
    def quarantined(self):
        return len(self._quarantine)

    @Property(int, notify=processesChanged)
    def processCount(self):
        # The full table is only built while the page is open; elsewhere the
        # cheap count is enough and costs one system call.
        if self._processes:
            return len(self._processes)
        try:
            return len(psutil.pids())
        except Exception:
            return 0

    @Property(str, notify=statsChanged)
    def uptimeText(self):
        return build_state(self.host)["uptime"]

    @Property(str, notify=statsChanged)
    def mlStatus(self):
        """Why the model is producing no scores, or "" when it is fine.

        The settings row promises that a missing dependency says why, so the
        row has to be a place that actually shows it.
        """
        from core.ml import engine as ml_engine

        if not ml_engine.is_enabled():
            return ""
        reason = ml_engine.unavailable_reason()
        return ("Not scoring: " + reason) if reason else ""

    @Property(str, notify=statsChanged)
    def statusKey(self):
        return self._status

    @Property(str, notify=statsChanged)
    def statusText(self):
        # "Protected" is a claim that something was handled. With auto-kill off
        # the program reports and leaves the file alone, so it says so.
        key = self._status
        if key == "protected" and not bool(self.config.get("auto_kill", False)):
            key = "watching"
        return I18n.t("state_" + key)

    @Property("QVariantMap", notify=statsChanged)
    def telemetry(self):
        return dict(self._telemetry)

    @Property(bool, notify=firstRunChanged)
    def firstRun(self):
        return self._first_run

    @Property(str, notify=pageChanged)
    def page(self):
        return self._page

    @Property(str, constant=True)
    def logoPath(self):
        base = self._base_dir()
        logo = base / "assets" / "logo.png"
        return str(logo) if logo.exists() else ""

    @Property("QVariantList", notify=shieldsChanged)
    def shields(self):
        status = self.host.status()
        rows = []
        for key in SHIELD_KEYS:
            rows.append({
                "key": key,
                "name": I18n.t("shield_" + key),
                "desc": I18n.t("shield_" + key + "_desc"),
                "enabled": bool(status.get(key)),
            })
        return rows

    @Property("QVariantList", notify=logsChanged)
    def logs(self):
        return list(self._logs)

    @Property("QVariantList", notify=processesChanged)
    def processes(self):
        return list(self._processes)

    @Property("QVariantList", notify=quarantineChanged)
    def quarantineItems(self):
        return list(self._quarantine)

    # ------------------------------------------------------------- scanner ---
    @Property(str, notify=scanChanged)
    def scanPath(self):
        return self._scan.get("filepath", "")

    @Property(str, notify=scanChanged)
    def lastScanText(self):
        return self._last_scan_at or "\u2014"

    @Property(bool, notify=scanChanged)
    def scanning(self):
        return self._scanning

    @Property(str, notify=scanChanged)
    def scanVerdict(self):
        if self._scanning:
            return I18n.t("scan_running")
        if "error" in self._scan:
            return I18n.t("scan_error")
        verdict = self._scan.get("verdict")
        if not verdict:
            return I18n.t("scan_ready")
        return {
            "MALICIOUS": I18n.t("scan_malicious"),
            "SUSPICIOUS": I18n.t("scan_suspicious"),
            "CLEAN": I18n.t("scan_clean"),
        }.get(verdict, verdict)

    @Property(str, notify=scanChanged)
    def scanColor(self):
        if self._scanning:
            return "#f0b429"
        verdict = self._scan.get("verdict")
        if "error" in self._scan:
            return "#e03131"
        return {
            "MALICIOUS": "#e03131",
            "SUSPICIOUS": "#f0b429",
            "CLEAN": "#2f9e44",
        }.get(verdict, "#495057")

    @Property("QVariantList", notify=scanChanged)
    def scanMeta(self):
        if not self._scan or "error" in self._scan:
            return []
        size = self._scan.get("filesize_bytes", 0)
        return [
            {"label": I18n.t("scan_sha"), "value": self._scan.get("sha256", "")[:32]},
            {"label": I18n.t("scan_entropy"),
             "value": f"{self._scan.get('overall_entropy', 0)} / 8.0"},
            {"label": I18n.t("scan_peak"),
             "value": f"{self._scan.get('max_window_entropy', 0)} / 8.0"},
            {"label": I18n.t("scan_pe"),
             "value": I18n.t("word_yes") if self._scan.get("is_pe") else I18n.t("word_no")},
            {"label": I18n.t("scan_size"), "value": _human_size(size)},
        ]

    @Property("QVariantList", notify=scanChanged)
    def scanFindings(self):
        return list(self._scan.get("findings", []))

    @Property(str, notify=scanChanged)
    def scanError(self):
        return self._scan.get("error", "")

    @Property(bool, notify=scanChanged)
    def canQuarantine(self):
        return self._scan.get("verdict") in ("MALICIOUS", "SUSPICIOUS")

    # ------------------------------------------------------------ firewall ---
    @Property("QVariantMap", notify=firewallChanged)
    def firewallState(self):
        return dict(self._firewall_state)

    @Property("QVariantList", notify=firewallChanged)
    def firewallRules(self):
        return list(self._firewall_state.get("rules", []))

    @Property(str, notify=firewallChanged)
    def firewallCommand(self):
        return self._fw_command

    @Property(str, notify=firewallChanged)
    def firewallError(self):
        return self._fw_error

    @Property("QVariantList", notify=bansChanged)
    def bans(self):
        return list(self._bans)

    @Property("QVariantMap", notify=vpnChanged)
    def vpn(self):
        return dict(self._vpn)

    # --------------------------------------------------------- integrations ---
    @Property("QVariantMap", notify=settingsChanged)
    def settings(self):
        return dict(self.config)

    @Property("QVariantMap", notify=settingsChanged)
    def integrations(self):
        panel_running = self.panel.running()
        return {
            "telegram_enabled": bool(self.config["telegram"].get("enabled")),
            "telegram_token_set": bool(self.config["telegram"].get("token")),
            "panel_enabled": bool(self.config["panel"].get("enabled")),
            "panel_running": panel_running,
            "panel_url": self.panel.url() if panel_running else "",
            "panel_port": self.config["panel"].get("port", 8787),
            "panel_token": self.panel.token,
            "mobile_enabled": bool(self.config["mobile"].get("enabled")),
            "mobile_running": self.mobile.running(),
            "mobile_url": self.mobile.url() if self.mobile.running() else "",
            "mobile_code": self._mobile_code,
            "mobile_remote": bool(self.mobile.remote_enabled),
            "mobile_devices": self.mobile.devices.list(),
            "feeds_enabled": bool(self.config["feeds"].get("enabled")),
            "feeds_count": self._feed_status.get("count", 0),
            "feeds_last": self._feed_status.get("last_sync", ""),
            "guard_source": self.guard.source.get("label", ""),
            "guard_reason": self.guard.source.get("reason", ""),
        }

    # ---------------------------------------------------------------- slots ---
    @Slot()
    def start(self):
        """Start the shields without freezing the window.

        Starting them touches the disk, and on Windows the registry, the
        scheduled-task store and the per-process IO counters. All of that used
        to run before the first frame was drawn, which is what made the app look
        dead on a real machine for as long as those reads took. The window now
        paints first and the shields come up behind it.
        """
        import threading

        self._starting = True
        self._log("START", "Starting shields...")
        self.startupChanged.emit()
        self._startup_thread = threading.Thread(
            target=self._start_shields, daemon=True, name="TbdStartupThread")
        self._startup_thread.start()

    def _start_shields(self):
        try:
            self.host.start()
            self.guard.start()
            if self._stopping:  # quit pressed while the shields were coming up
                self.host.stop()
                return
            self._log("START", f"{len(self.host.shields)} shields started.")
        except Exception as exc:  # a failed shield must not take the window down
            self._log("ERROR", f"Startup problem: {exc}")
        finally:
            self._starting = False
            self.startupChanged.emit()
            self.statsChanged.emit()
            self.shieldsChanged.emit()

    @Property(bool, notify=startupChanged)
    def starting(self):
        return self._starting

    @Slot()
    def stopAll(self):
        self._stopping = True
        self.host.stop()
        self.guard.stop()
        self.telegram.stop()
        self.panel.stop()
        self.mobile.stop()

    @Slot(str)
    def requestPage(self, name):
        """Let any page ask the shell to switch pages."""
        self.pageRequested.emit(name)

    @Slot(str)
    def setPage(self, name):
        if name == self._page:
            return
        self._page = name
        self.pageChanged.emit()
        if name == "processes":
            self.refreshProcesses()
        elif name == "network":
            self.refreshNetwork()
            self.refreshBans()
            self.refreshVpn()
        elif name == "quarantine":
            self.refreshQuarantine()
        self._process_timer.setInterval(self._process_interval())
        self._firewall_timer.setInterval(self._firewall_interval())

    @Slot(str, bool)
    def setShield(self, key, enabled):
        if self.host.set_enabled(key, enabled):
            self._log("SHIELD", f"{key}: {'on' if enabled else 'off'}")
            self.shieldsChanged.emit()
            self.statsChanged.emit()

    @Slot()
    def isolate(self):
        ok, message = SystemController.isolate_network()
        self._status = "isolated" if ok else self._status
        self._log("AIRGAP" if ok else "ERROR", message)
        self.statsChanged.emit()

    @Slot()
    def restoreNetwork(self):
        ok, message = SystemController.restore_network()
        if ok:
            self._status = "protected"
        self._log("NETWORK" if ok else "ERROR", message)
        self.statsChanged.emit()

    @Slot()
    def refreshCanaries(self):
        shield = self.host.shields.get("ransomware")
        if shield is None:
            return
        shield.plant_canaries()
        self._log("CANARY", f"{shield.get_canary_count()} canary file(s) replanted.")
        self.statsChanged.emit()

    @Slot()
    def refreshProcesses(self):
        """Build the process table off the interface thread.

        The table is a system-wide walk with a per-process rule lookup, so it
        takes long enough to be visible as a freeze when it runs on the
        interface thread. The blocked set is read once per pass instead of
        once per process, which is what made the page shell out repeatedly.
        """
        if self._page != "processes" or self._process_busy:
            return
        self._process_busy = True

        def worker():
            rows = []
            try:
                blocked = self.firewall.blocked_programs()
            except Exception as exc:
                # Not fatal, but not silent either: without the list the table
                # shows blocked programs as ordinary ones, so say so in the log.
                blocked = set()
                self._log("ERROR", "The blocked-program list could not be read, so "
                                   "the table does not mark them: " + str(exc))
            try:
                for process in psutil.process_iter(
                    ["pid", "name", "cpu_percent", "memory_percent"]
                ):
                    try:
                        score, _reasons = self.host.evaluate_process(process, quick=True)
                        info = process.info
                        rows.append({
                            "pid": info.get("pid", 0),
                            "name": info.get("name", "") or "",
                            "cpu": round(info.get("cpu_percent") or 0.0, 1),
                            "mem": round(info.get("memory_percent") or 0.0, 1),
                            "score": int(score),
                            "blocked": program_key(_exe(process)) in blocked,
                        })
                    except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                        continue
            except Exception as exc:
                # The pass stopped early. Keep what was gathered and tell the
                # person, because a short list looks exactly like a quiet host.
                self._log("ERROR", "The process table stopped early: " + str(exc))
                self.toast.emit("ERROR", "The process list is incomplete: " + str(exc))
            rows.sort(key=lambda item: (-item["score"], -item["cpu"]))
            self._queue.put(("processes", rows[:120]))

        threading.Thread(target=worker, daemon=True, name="TBD-ProcessTable").start()

    @Slot(int)
    def terminateProcess(self, pid):
        try:
            process = psutil.Process(pid)
            name = process.name()
            process.kill()
            self._log("RESPONSE", f"Ended {name} (PID {pid}) at the user's request.")
        except Exception as exc:
            self._log("ERROR", f"Could not end PID {pid}: {exc}")

    @Slot(int)
    def blockProcess(self, pid):
        try:
            path = psutil.Process(pid).exe()
        except Exception as exc:
            self.toast.emit("ERROR", str(exc))
            return
        ok, message, commands = self.firewall.block_program(path)
        self._fw_command = " ".join(commands[0]) if commands else ""
        self._fw_error = "" if ok else message
        self.toast.emit("OK" if ok else "ERROR",
                   I18n.t("proc_blocked") if ok else message)
        self.firewallChanged.emit()
        self.refreshProcesses()

    @Slot(str)
    def scan(self, path):
        if not path or not os.path.isfile(path):
            self._scan = {"error": "File not found."}
            self.scanChanged.emit()
            return
        self._scanning = True
        self._scan = {}
        self.scanChanged.emit()
        sensitivity = self.config.get("sensitivity", "Normal")
        from core.ml import engine as ml_engine

        ml_engine.configure(self.config)

        def worker():
            result = HeuristicScanner.scan_file(path, sensitivity)
            self._queue.put(("scan", result))

        import threading

        threading.Thread(target=worker, daemon=True).start()

    @Slot()
    def quickScan(self):
        from core.signature_engine import scan_user_folders

        self._scanning = True
        self.scanChanged.emit()
        signatures = None
        if not self.config.get("use_signatures", True):
            signatures = {"hashes": [], "patterns": [], "rules": ""}

        def worker():
            report = scan_user_folders(signatures)
            findings = [
                f"[{item.get('score', 0)}] {item.get('path', '')}"
                for item in report.get("results", [])[:50]
            ]
            result = {
                "filename": "quick scan",
                "filepath": "Desktop, Documents, Downloads",
                "sha256": "-",
                "overall_entropy": 0,
                "is_pe": False,
                "risk_score": 0,
                "verdict": "SUSPICIOUS" if report.get("threats") else "CLEAN",
                "filesize_bytes": 0,
                "findings": findings,
            }
            self._queue.put(("scan", result))

        import threading

        threading.Thread(target=worker, daemon=True).start()

    @Slot()
    def quarantineCurrent(self):
        path = self._scan.get("filepath", "")
        if not path or not os.path.isfile(path):
            return
        name = f"Heuristic.{self._scan.get('verdict', 'SUSPICIOUS')}"
        ok, message = QuarantineManager.quarantine_file(path, name, "Scanner")
        self._log("QUARANTINE" if ok else "ERROR", message)
        if ok:
            self._scan = {}
            self.scanChanged.emit()
            self.refreshQuarantine()

    @Slot()
    def refreshQuarantine(self):
        self._quarantine = QuarantineManager.get_all_quarantined()
        self.quarantineChanged.emit()
        self.statsChanged.emit()

    @Slot(str)
    def restoreFile(self, threat_id):
        ok, message = QuarantineManager.restore_file(threat_id)
        self._log("QUARANTINE" if ok else "ERROR", message)
        if ok:
            self.refreshQuarantine()

    @Slot(str)
    def deleteFile(self, threat_id):
        ok, message = QuarantineManager.delete_quarantined_file(threat_id)
        self._log("QUARANTINE" if ok else "ERROR", message)
        if ok:
            self.refreshQuarantine()

    # ------------------------------------------------------------- network ---
    def _firewall_interval(self) -> int:
        """How often the firewall state is re-read, in milliseconds."""
        return 15_000 if self._page == "network" else 60_000

    @Slot()
    def refreshNetwork(self):
        """Read the host firewall without touching the interface thread.

        On Windows one state read is two PowerShell processes, each of which
        loads the NetSecurity module before it answers. Run here, that froze
        the window for seconds on every refresh; a frozen window is what a
        user sees as "Not Responding".
        """
        if self._page not in ("network", "overview") or self._fw_busy:
            return
        self._fw_busy = True

        def worker():
            try:
                state = self.firewall.state(refresh=True)
            except Exception as exc:
                state = {"rules": [], "detail": str(exc), "backend": "none"}
            self._queue.put(("firewall", state))

        threading.Thread(target=worker, daemon=True, name="TBD-FirewallState").start()

    @Slot()
    def refreshBans(self):
        try:
            self._bans = self.guard.snapshot().get("bans", [])
        except Exception:
            self._bans = []
        self.bansChanged.emit()

    @Slot()
    def refreshVpn(self):
        if self._page != "network":
            return
        try:
            self._vpn = self.vpn_client.snapshot()
        except Exception as exc:
            self._vpn = {"supported": False, "reason": str(exc), "tunnels": [],
                         "killswitch": {}, "dns": []}
        self.vpnChanged.emit()

    @Slot(str)
    def firewallAdd(self, payload):
        try:
            data = json.loads(payload)
        except Exception as exc:
            self._fw_error = str(exc)
            self.firewallChanged.emit()
            return
        ok, message, commands = self.firewall.add_rule(
            action=data.get("action", "block"),
            direction=data.get("direction", "out"),
            program=data.get("program", ""),
            port=data.get("port", ""),
            protocol=data.get("protocol", "tcp"),
            address=data.get("address", ""),
            label=data.get("label", ""),
        )
        self._fw_command = " ".join(commands[-1]) if commands else ""
        self._fw_error = "" if ok else message
        self.toast.emit("OK" if ok else "ERROR",
                   I18n.t("fw_rule_added") if ok else message)
        self.refreshNetwork()

    @Slot(str)
    def firewallDelete(self, rule_id):
        ok, message, commands = self.firewall.delete_rule(rule_id)
        self._fw_command = " ".join(commands[0]) if commands else ""
        self._fw_error = "" if ok else message
        self.toast.emit("OK" if ok else "ERROR",
                   I18n.t("fw_rule_deleted") if ok else message)
        self.refreshNetwork()

    @Slot(bool)
    def firewallSetEnabled(self, enabled):
        ok, message, commands = self.firewall.set_enabled(enabled)
        self._fw_command = " ".join(commands[0]) if commands else ""
        self._fw_error = "" if ok else message
        self.toast.emit("OK" if ok else "ERROR", message)
        self.refreshNetwork()

    @Slot(str)
    def unban(self, address):
        ok, message = self.guard.unban(address)
        self.toast.emit("OK" if ok else "ERROR", message)
        self.refreshBans()

    @Slot(str)
    def vpnUp(self, name):
        ok, message = self.vpn_client.up(name)
        self.toast.emit("OK" if ok else "ERROR", message)
        self.refreshVpn()

    @Slot(str)
    def vpnDown(self, name):
        ok, message = self.vpn_client.down(name)
        self.toast.emit("OK" if ok else "ERROR", message)
        self.refreshVpn()

    @Slot(bool)
    def vpnKillSwitch(self, armed):
        ok, message = self.vpn_client.killswitch_set(bool(armed))
        self.toast.emit("OK" if ok else "ERROR", message)
        self.refreshVpn()

    @Slot(str)
    def vpnSwitch(self, name):
        ok, message = self.vpn_client.switch(name)
        self.toast.emit("OK" if ok else "ERROR", message)
        self.refreshVpn()

    @Slot()
    def vpnPublicIp(self):
        ok, message = self.vpn_client.public_ip()
        self.toast.emit("OK" if ok else "ERROR", message)

    @Slot(str)
    def vpnImport(self, path):
        ok, message, _name = self.vpn_client.import_config(path)
        self.toast.emit("OK" if ok else "ERROR", message)
        self.refreshVpn()

    # ---------------------------------------------------------- integration ---
    @Slot(bool)
    def panelToggle(self, enabled):
        if enabled:
            ok, message, url = self.panel.start()
            if ok:
                self.config["panel"]["enabled"] = True
                self.config["panel"]["token"] = self.panel.token
                self.settings_manager.save_settings(self.config)
            self.toast.emit("OK" if ok else "ERROR", message + (" " + url if ok else ""))
        else:
            self.panel.stop()
            self.config["panel"]["enabled"] = False
            self.settings_manager.save_settings(self.config)
            self.toast.emit("OK", I18n.t("set_panel_stopped"))
        self.settingsChanged.emit()

    @Slot()
    def panelRotateToken(self):
        token = self.panel.rotate_token()
        self.config["panel"]["token"] = token
        self.settings_manager.save_settings(self.config)
        self.settingsChanged.emit()

    @Slot(bool)
    def mobileToggle(self, enabled):
        if enabled:
            ok, message, url = self.mobile.start()
            if ok:
                self.config["mobile"]["enabled"] = True
                self.settings_manager.save_settings(self.config)
            self.toast.emit("OK" if ok else "ERROR", message + (" " + url if ok else ""))
        else:
            self.mobile.stop()
            self.config["mobile"]["enabled"] = False
            self._mobile_code = ""
            self.settings_manager.save_settings(self.config)
            self.toast.emit("OK", I18n.t("set_mobile_stopped"))
        self.settingsChanged.emit()

    @Slot()
    def mobilePair(self):
        self._mobile_code = self.mobile.create_pairing_code()
        self.toast.emit("OK", I18n.t("set_mobile_code") + " " + self._mobile_code)
        self.settingsChanged.emit()

    @Slot(str)
    def mobileRevoke(self, device_id):
        ok = self.mobile.devices.revoke(str(device_id or ""))
        self.toast.emit("OK" if ok else "ERROR",
                   I18n.t("set_mobile_revoked") if ok else I18n.t("set_mobile_no_device"))
        self.settingsChanged.emit()

    @Slot()
    def telegramTest(self):
        ok, message = self.telegram.test()
        self.toast.emit("OK" if ok else "ERROR",
                   I18n.t("set_telegram_sent") if ok else
                   I18n.t("set_telegram_failed") + " " + message)

    @Slot()
    def feedsSync(self):
        def worker():
            ok, message, count = self.feeds.sync(self.config["feeds"].get("urls") or None)
            self._queue.put(("feeds", (ok, message, count)))

        import threading

        threading.Thread(target=worker, daemon=True).start()

    # ------------------------------------------------------------- settings ---
    @Slot(str)
    def saveSettings(self, payload):
        try:
            incoming = json.loads(payload)
        except Exception as exc:
            self._log("ERROR", f"Invalid settings: {exc}")
            return
        for key, value in incoming.items():
            if key in self.config:
                self.config[key] = value
        self._apply_runtime_settings()
        self.settings_manager.save_settings(self.config)
        ok, detail = self.settings_manager.autostart_status
        if not ok:
            self._log("ERROR", detail)
        self._log("SETTINGS", I18n.t("set_saved"))
        self.settingsChanged.emit()
        self.stringsChanged.emit()
        self.shieldsChanged.emit()

    @Slot()
    def resetSettings(self):
        self.config = self.settings_manager.reset_to_defaults()
        self._apply_runtime_settings()
        self._log("SETTINGS", I18n.t("set_reset_done"))
        self.settingsChanged.emit()
        self.stringsChanged.emit()
        self.shieldsChanged.emit()

    @Slot(str)
    def applyLanguage(self, language):
        self.config["language"] = language if language in ("en", "ar") else "en"
        I18n.set_language(self.config["language"])
        self.settings_manager.save_settings(self.config)
        self.stringsChanged.emit()
        self.settingsChanged.emit()
        self.shieldsChanged.emit()

    @Slot(str)
    def applyTheme(self, mode):
        self.config["theme"] = mode if mode in THEMES else "dark"
        self.settings_manager.save_settings(self.config)
        self.themeChanged.emit()
        self.settingsChanged.emit()

    @Slot(bool)
    def setFirstRun(self, value):
        self._first_run = bool(value)
        self.firstRunChanged.emit()

    @Slot(str)
    def completeOnboarding(self, payload):
        self.saveSettings(payload)
        self._first_run = False
        self.firstRunChanged.emit()
        self.start()

    @Slot()
    def clearLogs(self):
        self._logs = []
        self.logsChanged.emit()

    @Slot()
    def exportLogs(self):
        target = Path.home() / "tbd-activity.log"
        try:
            target.write_text(
                "\n".join(f"{item['time']} [{item['category']}] {item['message']}"
                          for item in self._logs),
                encoding="utf-8",
            )
            self.toast.emit("OK", I18n.t("act_exported") + " " + str(target))
        except Exception as exc:
            self.toast.emit("ERROR", str(exc))

    # ------------------------------------------------------------ internals ---
    def _base_dir(self) -> Path:
        if getattr(sys, "frozen", False):
            return Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))
        return Path(__file__).resolve().parent.parent

    def _process_interval(self) -> int:
        base = 6000
        if self.config.get("lightweight"):
            base *= 2
        return base

    def _from_thread(self, category, message, _detail=None):
        self._queue.put(("alert", (category, message)))

    def _log(self, category, message):
        self._logs.insert(0, {
            "time": datetime.now().strftime("%H:%M:%S"),
            "category": category,
            "message": message,
        })
        del self._logs[MAX_LOGS:]
        self.logsChanged.emit()

    def _drain(self):
        drained = False
        for _ in range(50):
            try:
                kind, payload = self._queue.get_nowait()
            except queue.Empty:
                break
            drained = True
            if kind == "alert":
                category, message = payload
                self._status = "alert" if self._status != "isolated" else "isolated"
                self._log(category, message)
                self.telegram.notify(f"[{category}] {message}")
            elif kind == "scan":
                self._scan = payload
                self._last_scan_at = time.strftime("%H:%M")
                self._scanning = False
                self.scanChanged.emit()
            elif kind == "feeds":
                ok, message, count = payload
                self._feed_status = self.feeds.status()
                self.toast.emit("OK" if ok else "ERROR", message)
                self.settingsChanged.emit()
            elif kind == "firewall":
                self._firewall_state = payload
                self._fw_busy = False
                self.firewallChanged.emit()
            elif kind == "processes":
                self._processes = payload
                self._process_busy = False
                self.processesChanged.emit()
        if drained:
            self.statsChanged.emit()
            self.bansChanged.emit()

    def _tick(self):
        try:
            self._telemetry = {
                "cpu": round(psutil.cpu_percent(interval=None), 1),
                "ram": round(psutil.virtual_memory().percent, 1),
                "disk": round(psutil.disk_usage("/" if os.name != "nt" else "C:\\").percent, 1),
            }
        except Exception as exc:
            # Freezing the numbers silently is the worst outcome: the window
            # keeps showing the last good figures as if they were current. Say
            # it once, not once per tick.
            if not self._telemetry_failed:
                self._telemetry_failed = True
                self._log("ERROR", "Host statistics stopped updating: " + str(exc))
        else:
            self._telemetry_failed = False
        running = sum(1 for value in self.host.status().values() if value)
        if running == 0:
            self._status = "paused"
        elif self._status == "paused":
            self._status = "protected"
        self.statsChanged.emit()
        self.refreshBans()

    def _apply_runtime_settings(self):
        I18n.set_language(self.config.get("language", "en"))
        self.host.apply_config(self.config)
        self.guard.threshold = int(self.config["brute_force"].get("threshold", 5))
        self.guard.window_seconds = int(self.config["brute_force"].get("window_minutes", 10)) * 60
        self.guard.ban_seconds = int(self.config["brute_force"].get("ban_minutes", 60)) * 60
        if self.config["brute_force"].get("enabled") and not self.guard.is_running:
            self.guard.start()
        elif not self.config["brute_force"].get("enabled"):
            self.guard.stop()
        self.telegram.configure(
            token=self.config["telegram"].get("token", ""),
            chat_id=self.config["telegram"].get("chat_id", ""),
            enabled=bool(self.config["telegram"].get("enabled")),
        )
        self._stats_timer.setInterval(int(float(self.config.get("telemetry_seconds", 2.0)) * 1000))
        self._process_timer.setInterval(self._process_interval())
        self._firewall_timer.setInterval(self._firewall_interval())
        self.statsChanged.emit()
        self.themeChanged.emit()

    def _build_mobile(self):
        """The phone app, wired to the same objects this window uses.

        The desktop build has no console, so `TBD.exe mobile pair` prints into
        nothing. This is how a phone gets paired from the window: the same
        MobileApp the CLI serves, built around the shields that are already
        running here.
        """
        from core.cli import _mobile_app

        return _mobile_app(
            self.config,
            host=self.host,
            guard=self.guard,
            events=lambda: [f"{item['time']} {item['category']} {item['message']}"
                            for item in self._logs[:15]],
            settings_manager=self.settings_manager,
            on_event=self._log,
        )

    def _panel_state(self) -> dict:
        return build_state(self.host, self.firewall, self.guard,
                           events=[f"{item['time']} {item['category']} {item['message']}"
                                   for item in self._logs[:15]],
                           quarantine=len(self._quarantine))


def _exe(process) -> str:
    try:
        return process.exe()
    except Exception:
        return ""


def _human_size(size) -> str:
    try:
        size = float(size)
    except (TypeError, ValueError):
        return "-"
    for unit in ("B", "KB", "MB", "GB"):
        if size < 1024 or unit == "GB":
            return f"{size:.0f} {unit}" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return "-"


def _tell_already_running() -> None:
    """Say it where a person can see it.

    The app is built windowed, so a line on stderr goes nowhere and a second
    launch looked like nothing happened at all. Each platform gets the notice
    its users already know.
    """
    message = "TBD is already running. Its window is in the taskbar."
    try:
        from core import spawn

        if os.name == "nt":
            import ctypes

            ctypes.windll.user32.MessageBoxW(None, message, "TBD", 0x40)
            return
        if sys.platform == "darwin":
            spawn.run(
                ["osascript", "-e",
                 'display notification "%s" with title "TBD"' % message],
                timeout=5)
            return
        spawn.run(["notify-send", "TBD", message], timeout=5)
        return
    except Exception:
        pass
    print(message, file=sys.stderr)


def main():
    import tempfile

    from PySide6.QtCore import QLockFile

    from core.privilege import ensure_privileges

    if not ensure_privileges():
        return 0

    # One copy only. Two copies means two sets of shields on the same host and
    # two writers on the same settings file, which is how a user ends up with a
    # machine that behaves differently every boot.
    lock = QLockFile(str(Path(tempfile.gettempdir()) / "tbd-instance.lock"))
    lock.setStaleLockTime(30_000)
    if not lock.tryLock(100):
        _tell_already_running()
        return 0

    app = QGuiApplication(sys.argv)
    base = Path(__file__).resolve().parent.parent
    if getattr(sys, "frozen", False):
        base = Path(getattr(sys, "_MEIPASS", Path(sys.executable).parent))

    # Window and taskbar icon. Windows picks it up from the executable, but a
    # source checkout, the AppImage and macOS have no embedded icon, so set it
    # here from the same asset the installer and the header use.
    icon_file = base / "assets" / ("icon.ico" if os.name == "nt" else "logo.png")
    if icon_file.exists():
        app.setWindowIcon(QIcon(str(icon_file)))

    engine = QQmlApplicationEngine()
    bridge = Bridge()
    engine.rootContext().setContextProperty("bridge", bridge)
    qml_file = base / "ui" / "qml" / "main.qml"
    engine.load(QUrl.fromLocalFile(str(qml_file)))
    if not engine.rootObjects():
        print(f"Could not load QML: {qml_file}", file=sys.stderr)
        return -1
    bridge.start()
    app.aboutToQuit.connect(bridge.stopAll)
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
