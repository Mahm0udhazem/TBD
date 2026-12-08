"""Low-level OS controls: privilege check, air-gap, restore, telemetry.

Windows uses netsh/ipconfig. Linux uses iproute2. macOS uses networksetup.
Unsupported operations return a clear message instead of raising.
"""

import os
import subprocess

import psutil


def _run(command: list) -> tuple[bool, str]:
    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=15,
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        return result.returncode == 0, (result.stderr or result.stdout or "").strip()
    except FileNotFoundError:
        return False, "Required system command is not available."
    except subprocess.TimeoutExpired:
        return False, "The system command did not answer within 15 seconds."
    except Exception as exc:
        return False, str(exc)


class SystemController:
    @staticmethod
    def is_admin() -> bool:
        try:
            if os.name == "nt":
                import ctypes
                return bool(ctypes.windll.shell32.IsUserAnAdmin())
            return os.geteuid() == 0
        except Exception:
            return False

    @staticmethod
    def get_network_adapters() -> list:
        if os.name == "nt":
            ok, output = _run(["netsh", "interface", "show", "interface"])
            if ok:
                import re
                adapters = []
                for line in output.splitlines():
                    if any(word in line for word in ("Enabled", "Connected", "Disabled", "Disconnected")):
                        parts = re.split(r"\s{2,}", line.strip())
                        if len(parts) >= 4:
                            adapters.append(parts[3])
                if adapters:
                    return adapters
            return ["Wi-Fi", "Ethernet"]

        if sys_platform() == "linux":
            ok, output = _run(["ip", "-o", "link", "show"])
            if ok:
                adapters = []
                for line in output.splitlines():
                    parts = line.split(":", 2)
                    if len(parts) >= 2:
                        name = parts[1].strip().split("@")[0]
                        if name and name != "lo":
                            adapters.append(name)
                return adapters
            return []

        if sys_platform() == "darwin":
            ok, output = _run(["networksetup", "-listallhardwareports"])
            if ok:
                adapters = []
                for line in output.splitlines():
                    if line.startswith("Device:"):
                        adapters.append(line.split(":", 1)[1].strip())
                return adapters
            return []

        return []


    @classmethod
    def isolate_network(cls) -> tuple[bool, str]:
        if not cls.is_admin():
            return False, "Administrator/root privileges required to isolate the network."

        actions = []
        if os.name == "nt":
            _run(["ipconfig", "/release"])
            actions.append("IP configuration released")
            adapters = cls.get_network_adapters()
            disabled = 0
            for adapter in adapters:
                ok, _ = _run(["netsh", "interface", "set", "interface",
                              f"name={adapter}", "admin=disabled"])
                disabled += int(ok)
            actions.append(f"Disabled {disabled} network adapter(s)")
            return True, " | ".join(actions)

        if sys_platform() == "linux":
            adapters = cls.get_network_adapters()
            disabled = 0
            for adapter in adapters:
                ok, _ = _run(["ip", "link", "set", adapter, "down"])
                disabled += int(ok)
            actions.append(f"Disabled {disabled} network interface(s)")
            return True, " | ".join(actions)

        if sys_platform() == "darwin":
            ok, _ = _run(["networksetup", "-setairportpower", "en0", "off"])
            actions.append("AirPort disabled" if ok else "Could not disable AirPort")
            return True, " | ".join(actions)

        return False, "Network isolation is not supported on this platform."


    @classmethod
    def restore_network(cls) -> tuple[bool, str]:
        if not cls.is_admin():
            return False, "Administrator/root privileges required to restore the network."

        actions = []
        if os.name == "nt":
            adapters = cls.get_network_adapters()
            enabled = 0
            for adapter in adapters:
                ok, _ = _run(["netsh", "interface", "set", "interface",
                              f"name={adapter}", "admin=enabled"])
                enabled += int(ok)
            actions.append(f"Re-enabled {enabled} network adapter(s)")
            _run(["ipconfig", "/renew"])
            actions.append("IP configuration renewed")
            return True, " | ".join(actions)

        if sys_platform() == "linux":
            adapters = cls.get_network_adapters()
            enabled = 0
            for adapter in adapters:
                ok, _ = _run(["ip", "link", "set", adapter, "up"])
                enabled += int(ok)
            actions.append(f"Re-enabled {enabled} network interface(s)")
            return True, " | ".join(actions)

        if sys_platform() == "darwin":
            ok, _ = _run(["networksetup", "-setairportpower", "en0", "on"])
            actions.append("AirPort enabled" if ok else "Could not enable AirPort")
            return True, " | ".join(actions)

        return False, "Network restore is not supported on this platform."


    @classmethod
    def block_process_network(cls, executable: str) -> tuple[bool, str]:
        """Block outbound traffic for one executable using the OS firewall."""
        if not cls.is_admin():
            return False, "Administrator/root privileges required to edit firewall rules."
        if os.name == "nt":
            import hashlib
            rule_name = "TBD_Block_" + hashlib.sha256(executable.encode("utf-8")).hexdigest()[:12]
            ok, detail = _run([
                "netsh", "advfirewall", "firewall", "add", "rule",
                f"name={rule_name}", "dir=out", "action=block",
                f'program="{executable}"', "enable=yes",
            ])
            return ok, detail or f"Outbound traffic blocked for {executable}"
        return False, "Per-process firewall blocking is available on Windows in this build."

    @classmethod
    def unblock_process_network(cls, executable: str) -> tuple[bool, str]:
        if not cls.is_admin():
            return False, "Administrator/root privileges required to edit firewall rules."
        if os.name == "nt":
            import hashlib
            rule_name = "TBD_Block_" + hashlib.sha256(executable.encode("utf-8")).hexdigest()[:12]
            ok, detail = _run([
                "netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"
            ])
            return ok, detail or f"Firewall rule removed for {executable}"
        return False, "Per-process firewall blocking is available on Windows in this build."

    @staticmethod
    def get_system_telemetry() -> dict:
        try:
            disk_path = "C:\\" if os.name == "nt" else "/"
            return {
                "cpu_percent": psutil.cpu_percent(interval=None),
                "ram_percent": psutil.virtual_memory().percent,
                "disk_usage": psutil.disk_usage(disk_path).percent,
                "total_processes": len(psutil.pids()),
            }
        except Exception:
            return {
                "cpu_percent": 0.0,
                "ram_percent": 0.0,
                "disk_usage": 0.0,
                "total_processes": 0,
            }


def sys_platform() -> str:
    import sys
    return sys.platform
