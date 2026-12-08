import json
import os
import threading
import time
from typing import Callable, Optional

import psutil

try:
    import tbd_core
except ImportError:
    tbd_core = None

class BehavioralEngine:
    """
    Real-Time Behavioral Process & LOLBins Sentinel:
    Monitors running processes, command lines, parent-child lineages, and abnormal resource bursts
    to detect in-memory threats, zero-day scripts, and living-off-the-land attacks.
    """

    # Suspicious LOLBins and their high-risk argument patterns
    RISKY_COMMAND_PATTERNS = [
        # PowerShell evasion & payload stagers
        ("powershell", ["-enc", "-encodedcommand", "downloadstring", "bypass", "hidden", "invoke-expression", "iex", "net.webclient"]),
        ("pwsh", ["-enc", "-encodedcommand", "downloadstring", "bypass", "hidden", "invoke-expression", "iex"]),
        # Ransomware shadow copy deletion
        ("vssadmin", ["delete", "shadows", "resize", "shadowstorage"]),
        ("wmic", ["shadowcopy", "delete", "process", "call", "create"]),
        ("bcdedit", ["recoveryenabled", "bootstatuspolicy", "ignoreallfailures"]),
        ("wbadmin", ["delete", "catalog", "systemstatebackup"]),
        # LOLBin downloaders & decoders
        ("certutil", ["-urlcache", "-split", "decode"]),
        ("bitsadmin", ["/transfer", "download"]),
        # Script hosts running from temp
        ("mshta", ["javascript:", "vbscript:", "http://", "https://"]),
        ("cscript", [".vbs", ".js", "appdata", "temp"]),
        ("wscript", [".vbs", ".js", "appdata", "temp"]),
        ("regsvr32", ["/s", "/u", "/i:", "scrobj.dll"]),
        ("rundll32", ["javascript:", "shell32.dll,shellexec_rundll", "appdata", "temp"])
    ]

    # Malicious parent-child associations (e.g. Office or PDF spawning shell)
    VULNERABLE_PARENTS = {
        "winword.exe": ["cmd.exe", "powershell.exe", "cscript.exe", "wscript.exe"],
        "excel.exe": ["cmd.exe", "powershell.exe", "cscript.exe", "wscript.exe"],
        "powerpnt.exe": ["cmd.exe", "powershell.exe"],
        "acrord32.exe": ["cmd.exe", "powershell.exe"],
        "acrobat.exe": ["cmd.exe", "powershell.exe"],
        "outlook.exe": ["cmd.exe", "powershell.exe", "powershell_ise.exe"]
    }

    # Names worth a full evaluation. Anything else gets a name-only check, so
    # listing a thousand processes does not mean a thousand cmdline() calls.
    WATCHED_NAMES = frozenset(
        [name for name, _flags in RISKY_COMMAND_PATTERNS]
        + [child for children in VULNERABLE_PARENTS.values() for child in children]
    )

    def __init__(self, alert_callback: Optional[Callable[[str, str, dict], None]] = None, auto_kill: bool = True):
        self.alert_callback = alert_callback
        self.auto_kill = auto_kill
        self.is_running = False
        self._thread: Optional[threading.Thread] = None
        self.monitored_pids = set()
        self.detected_threats = []

    def start(self):
        """Starts real-time process behavioral sentinel."""
        if self.is_running:
            return
        self.is_running = True
        self._thread = threading.Thread(target=self._monitor_loop, daemon=True, name="BehavioralSentinelThread")
        self._thread.start()

    def stop(self):
        """Stops process behavioral sentinel."""
        self.is_running = False

    def quick_score(self, proc: psutil.Process) -> tuple[int, list[str]]:
        """Name-only score for a process table refresh.

        Only the handful of names that can score above zero pay for the
        expensive calls (cmdline, exe, ancestors). On a busy host this is the
        difference between a few milliseconds and a few hundred.
        """
        try:
            name = (proc.info.get("name") if proc.info else None) or proc.name()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return 0, []
        lowered = name.lower()
        if lowered in self.WATCHED_NAMES:
            return self.evaluate_process(proc)
        try:
            parent = proc.parent()
            parent_name = parent.name().lower() if parent else ""
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            parent_name = ""
        if parent_name and lowered in self.VULNERABLE_PARENTS.get(parent_name, ()):
            return 80, [f"Dangerous process chain: {parent_name} -> {lowered}"]
        return 0, []

    def evaluate_process(self, proc: psutil.Process) -> tuple[int, list[str]]:
        """
        Evaluates a single process against behavioral anomaly matrix.
        Returns: (risk_score: 0-100, reasons: list[str])
        """
        risk_score = 0
        reasons = []

        try:
            name = (proc.info.get("name") if proc.info else None) or proc.name()
            name = name.lower()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            return 0, []

        # Each property can be blocked independently. A single AccessDenied
        # must not disable all the other rules for this process.
        try:
            cmdline = " ".join(proc.cmdline()).lower()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            cmdline = ""
        try:
            exe_path = proc.exe().lower()
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            exe_path = ""

        used_native = False
        if tbd_core is not None:
            try:
                parent_name = ""
                try:
                    parent = proc.parent()
                    if parent:
                        parent_name = parent.name()
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    pass
                native = json.loads(
                    tbd_core.evaluate_behavior(name, cmdline, exe_path, parent_name)
                )
                risk_score, reasons = native["score"], list(native["reasons"])
                used_native = True
            except Exception:
                pass

        if not used_native:
            # Rule 1: LOLBin abuse (pure-Python fallback)
            for target_bin, suspicious_flags in self.RISKY_COMMAND_PATTERNS:
                if target_bin in name:
                    matched_flags = [flag for flag in suspicious_flags if flag in cmdline]
                    if matched_flags:
                        risk_score += len(matched_flags) * 35
                        reasons.append(
                            f"Suspicious LOLBin invocation ({name}) with flags: {', '.join(matched_flags)}"
                        )

            # Rule 2: Parent-Child anomaly (Macro/PDF Exploit)
            try:
                parent = proc.parent()
                if parent and parent.name().lower() in self.VULNERABLE_PARENTS:
                    parent_name = parent.name().lower()
                    if name in self.VULNERABLE_PARENTS[parent_name]:
                        risk_score += 80
                        reasons.append(
                            f"Dangerous Parent-Child lineage: {parent_name} spawned shell {name}"
                        )
            except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                pass

            # Rule 3: Execution from a temp directory with hidden arguments
            temp_hints = ("appdata\\local\\temp", "\\appdata\\roaming", "/tmp/", "/var/folders/")
            if any(hint in exe_path for hint in temp_hints):
                if any(x in cmdline for x in ["-w hidden", "-windowstyle hidden", "/min", "start /b"]):
                    risk_score += 75
                    reasons.append(f"Hidden process execution from a temporary directory: {name}")

        # Rule 4: deeper lineage. An Office file that spawns a shell through a
        # script host is still suspicious even when the direct parent is clean.
        try:
            ancestor = proc.parent()
            ancestor = ancestor.parent() if ancestor else None
            depth = 0
            while ancestor is not None and depth < 4:
                ancestor_name = ancestor.name().lower()
                if ancestor_name in self.VULNERABLE_PARENTS:
                    if name in self.VULNERABLE_PARENTS[ancestor_name]:
                        risk_score += 80
                        reasons.append(
                            f"Dangerous process chain: {ancestor_name} -> ... -> {name}"
                        )
                        break
                ancestor = ancestor.parent()
                depth += 1
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            pass

        return min(risk_score, 100), reasons

    def _monitor_loop(self):
        current_pid = os.getpid()

        while self.is_running:
            try:
                for proc in psutil.process_iter(['pid', 'name', 'cmdline', 'exe']):
                    if not self.is_running:
                        break

                    pid = proc.info.get('pid')
                    if not pid or pid == current_pid or pid <= 4 or pid in self.monitored_pids:
                        continue

                    risk_score, reasons = self.evaluate_process(proc)

                    if risk_score >= 70:
                        # Threat detected!
                        self.monitored_pids.add(pid)
                        proc_name = proc.info.get('name', 'Unknown')
                        
                        threat_details = {
                            "pid": pid,
                            "name": proc_name,
                            "risk_score": risk_score,
                            "reasons": reasons,
                            "cmdline": " ".join(proc.info.get('cmdline') or [])
                        }
                        self.detected_threats.append(threat_details)

                        action_taken = "Flagged & Logged"
                        if self.auto_kill:
                            try:
                                proc.kill()
                                action_taken = "NEUTRALIZED (Process Terminated)"
                            except Exception as e:
                                action_taken = f"Failed to terminate ({str(e)})"

                        alert_summary = (
                            f"ZERO-DAY / BEHAVIORAL THREAT [{action_taken}]: "
                            f"{proc_name} (PID: {pid}) | Risk Score: {risk_score}/100 | "
                            f"Findings: {'; '.join(reasons)}"
                        )

                        if self.alert_callback:
                            self.alert_callback("BEHAVIORAL_THREAT", alert_summary, threat_details)

            except Exception:
                pass

            time.sleep(1.0)
