"""WireGuard tunnel control.

TBD starts and stops tunnel configurations that already exist on the host. It
does not create keys, does not act as a VPN server and does not touch routing
beyond what wg-quick itself does. If wg-quick is missing, the page says so.

Windows has no equivalent command line (WireGuard for Windows installs a
service per tunnel), so status there is reported as unsupported rather than
guessed at.
"""

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

CONFIG_DIR = Path("/etc/wireguard")


def _run(command: list, timeout: int = 20) -> tuple:
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=timeout)
        return result.returncode, ((result.stdout or "") + (result.stderr or "")).strip()
    except FileNotFoundError:
        return 127, "Command not available: " + command[0]
    except subprocess.TimeoutExpired:
        return 124, "Command timed out."
    except Exception as exc:
        return 1, str(exc)


class WireGuard:
    def __init__(self, config_dir: Path = CONFIG_DIR):
        self.config_dir = Path(config_dir)

    def supported(self) -> bool:
        if os.name == "nt":
            return False
        return bool(shutil.which("wg-quick")) and bool(shutil.which("wg"))

    def reason(self) -> str:
        if os.name == "nt":
            return "WireGuard for Windows runs as a service and has no command line to drive."
        if not shutil.which("wg-quick"):
            return "wg-quick is not installed."
        if not shutil.which("wg"):
            return "wg is not installed."
        return ""

    def configs(self) -> list:
        if not self.config_dir.exists():
            return []
        names = []
        try:
            for item in sorted(self.config_dir.glob("*.conf")):
                if item.is_file():
                    names.append(item.stem)
        except Exception:
            return []
        return names

    def snapshot(self) -> dict:
        return {
            "supported": self.supported(),
            "reason": self.reason(),
            "config_dir": str(self.config_dir),
            "tunnels": [self.status(name) for name in self.configs()],
        }

    def status(self, name: str) -> dict:
        name = self._clean(name)
        entry = {"name": name, "active": False, "peers": [], "error": ""}
        if not self.supported():
            entry["error"] = self.reason()
            return entry
        code, output = _run(["wg", "show", name])
        if code != 0:
            return entry
        entry["active"] = True
        peer = None
        for line in output.splitlines():
            line = line.strip()
            if line.startswith("peer:"):
                peer = {"public_key": line.split(":", 1)[1].strip(),
                        "handshake": "", "endpoint": ""}
                entry["peers"].append(peer)
            elif peer is not None and line.startswith("latest handshake:"):
                peer["handshake"] = line.split(":", 1)[1].strip()
            elif peer is not None and line.startswith("endpoint:"):
                peer["endpoint"] = line.split(":", 1)[1].strip()
        return entry

    def up(self, name: str) -> tuple:
        name = self._clean(name)
        if not self.supported():
            return False, self.reason()
        if not self._exists(name):
            return False, "No such configuration: " + name
        code, output = _run(["wg-quick", "up", name], timeout=40)
        return code == 0, output or ("Tunnel " + name + " is up.")

    def down(self, name: str) -> tuple:
        name = self._clean(name)
        if not self.supported():
            return False, self.reason()
        if not self._exists(name):
            return False, "No such configuration: " + name
        code, output = _run(["wg-quick", "down", name], timeout=40)
        return code == 0, output or ("Tunnel " + name + " is down.")

    # -- helpers ------------------------------------------------------------
    @staticmethod
    def _clean(name: str) -> str:
        """Only a plain interface name is accepted, never a path."""
        return re.sub(r"[^A-Za-z0-9_.-]", "", str(name or ""))

    def _exists(self, name: str) -> bool:
        return (self.config_dir / (name + ".conf")).exists()
