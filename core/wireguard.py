"""WireGuard tunnel control.

TBD starts and stops tunnel configurations that already exist on the host. It
does not create keys, does not act as a VPN server and does not touch routing
beyond what wg-quick itself does. If the tools are missing, the page says so.

Linux and macOS go through wg-quick, which is the documented way to bring a
`/etc/wireguard/<name>.conf` up. Windows has no wg-quick: WireGuard for Windows
runs one service per tunnel, installed from a configuration file, so the same
operations are the installer's own switches and the service manager, and peer
handshakes are reported as unavailable rather than guessed at.

The profile is read for three things the rest of the feature needs: the
interface name, the server address the kill switch has to allow, and the DNS
servers the tunnel is supposed to pin. The private key is never returned.
"""

import os
import re
import shutil
import subprocess
from pathlib import Path

SUFFIXES = (".conf",)
TUNNEL_PREFIX = "WireGuardTunnel$"


def default_config_dir() -> Path:
    if os.name == "nt":
        root = os.environ.get("ProgramData") or r"C:\ProgramData"
        return Path(root) / "TBD" / "wireguard"
    return Path("/etc/wireguard")


def parse_config(text: str) -> dict:
    """Read a WireGuard profile without keeping anything secret.

    Returns the addresses, the DNS servers and one entry per peer with the
    endpoint split into host and port. The private key is only reported as
    present, because a status page has no reason to hold it.
    """
    profile = {"addresses": [], "dns": [], "peers": [], "has_private_key": False,
               "error": ""}
    section = ""
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line.strip("[]").strip().lower()
            continue
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip().lower()
        value = value.strip()
        if section == "interface":
            if key == "privatekey" and value:
                profile["has_private_key"] = True
            elif key == "address":
                profile["addresses"].extend(
                    item.strip() for item in value.split(",") if item.strip())
            elif key == "dns":
                profile["dns"].extend(
                    item.strip() for item in value.split(",") if item.strip())
        elif section == "peer":
            if key == "publickey":
                profile["peers"].append({"public_key": value, "endpoint": None,
                                         "allowed_ips": []})
            elif key == "endpoint" and profile["peers"]:
                profile["peers"][-1]["endpoint"] = _split_endpoint(value)
            elif key == "allowedips" and profile["peers"]:
                profile["peers"][-1]["allowed_ips"].extend(
                    item.strip() for item in value.split(",") if item.strip())
    if not profile["has_private_key"]:
        profile["error"] = ("This is not a client profile: it has no PrivateKey under "
                            "[Interface].")
    elif not profile["peers"]:
        profile["error"] = "This profile has no [Peer] section, so there is nothing to reach."
    return profile


def _split_endpoint(value: str) -> dict:
    value = str(value or "").strip()
    if not value:
        return None
    if value.startswith("["):  # [2001:db8::1]:51820
        host, _, rest = value[1:].partition("]")
        port = rest.lstrip(":") or "51820"
        return {"host": host, "port": port}
    host, _, port = value.rpartition(":")
    if not host:
        return {"host": value, "port": "51820"}
    return {"host": host, "port": port or "51820"}


def _run(command: list, timeout: int = 20) -> tuple:
    from core import spawn

    try:
        result = spawn.run(command, timeout=timeout)
        return result.returncode, ((result.stdout or "") + (result.stderr or "")).strip()
    except FileNotFoundError:
        return 127, "Command not available: " + command[0]
    except subprocess.TimeoutExpired:
        return 124, "Command timed out."
    except Exception as exc:
        return 1, str(exc)


def wireguard_exe() -> str:
    found = shutil.which("wireguard.exe") or shutil.which("wireguard")
    if found:
        return found
    if os.name == "nt":
        for candidate in (r"C:\Program Files\WireGuard\wireguard.exe",
                          r"C:\Program Files (x86)\WireGuard\wireguard.exe"):
            if Path(candidate).exists():
                return candidate
    return ""


class WireGuard:
    def __init__(self, config_dir: Path = None):
        self.config_dir = Path(config_dir) if config_dir else default_config_dir()

    # -- capability ---------------------------------------------------------
    def supported(self) -> bool:
        if os.name == "nt":
            return bool(wireguard_exe())
        return bool(shutil.which("wg-quick")) and bool(shutil.which("wg"))

    def reason(self) -> str:
        if os.name == "nt":
            if not wireguard_exe():
                return ("The WireGuard for Windows client is not installed. Install it "
                        "from wireguard.com, then connect again.")
            return ""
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

    def path(self, name: str) -> Path:
        return self.config_dir / (self._clean(name) + ".conf")

    def profile(self, name: str) -> dict:
        try:
            return parse_config(self.path(name).read_text(encoding="utf-8",
                                                          errors="replace"))
        except OSError:
            return {"addresses": [], "dns": [], "peers": [], "has_private_key": False,
                    "error": "No such configuration: " + str(name)}

    # -- state --------------------------------------------------------------
    def snapshot(self) -> dict:
        return {
            "supported": self.supported(),
            "reason": self.reason(),
            "config_dir": str(self.config_dir),
            "tunnels": [self.status(name) for name in self.configs()],
        }

    def status(self, name: str) -> dict:
        name = self._clean(name)
        profile = self.profile(name)
        entry = {
            "name": name,
            "kind": "wireguard",
            "active": False,
            "interface": name,
            "peers": [],
            "peers_available": os.name != "nt",
            "endpoints": [dict(peer["endpoint"], proto="udp")
                          for peer in profile.get("peers", []) if peer.get("endpoint")],
            "dns": list(profile.get("dns", [])),
            "error": "",
            "detail": "",
        }
        if not self.supported():
            entry["error"] = self.reason()
            return entry
        if os.name == "nt":
            code, output = _run(["sc.exe", "query", TUNNEL_PREFIX + name])
            if code != 0:
                entry["detail"] = "Not running."
                return entry
            running = "RUNNING" in (output or "").upper()
            entry["active"] = running
            entry["detail"] = ("The Windows tunnel service is running." if running
                               else "The tunnel service exists but is stopped.")
            return entry
        code, output = _run(["wg", "show", name])
        if code != 0:
            entry["detail"] = "Not running."
            return entry
        entry["active"] = True
        entry["detail"] = "The interface is up."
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

    # -- lifecycle ----------------------------------------------------------
    def up(self, name: str) -> tuple:
        name = self._clean(name)
        if not self.supported():
            return False, self.reason()
        if not self._exists(name):
            return False, "No such configuration: " + name
        if os.name == "nt":
            code, output = _run([wireguard_exe(), "/installtunnelservice",
                                 str(self.path(name))], timeout=40)
            if code != 0:
                return False, output or ("Windows refused to install the tunnel service "
                                         "for " + name + ".")
            running = self.status(name)
            if not running["active"]:
                return False, ("The tunnel service was installed but is not running: "
                               + (running["detail"] or "no state reported"))
            return True, "Tunnel " + name + " is up."
        code, output = _run(["wg-quick", "up", name], timeout=40)
        return code == 0, output or ("Tunnel " + name + " is up.")

    def down(self, name: str) -> tuple:
        name = self._clean(name)
        if not self.supported():
            return False, self.reason()
        if not self._exists(name):
            return False, "No such configuration: " + name
        if os.name == "nt":
            code, output = _run([wireguard_exe(), "/uninstalltunnelservice", name],
                                timeout=40)
            if code != 0 and "not installed" not in (output or "").lower():
                return False, output or ("Windows refused to remove the tunnel service "
                                         "for " + name + ".")
            return True, "Tunnel " + name + " is down."
        code, output = _run(["wg-quick", "down", name], timeout=40)
        return code == 0, output or ("Tunnel " + name + " is down.")

    # -- import -------------------------------------------------------------
    def import_config(self, source: Path, overwrite: bool = False) -> tuple:
        source = Path(source)
        if not source.is_file():
            return False, "There is no file at " + str(source), ""
        try:
            text = source.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return False, "Could not read that configuration: " + str(exc), ""
        profile = parse_config(text)
        if profile["error"]:
            return False, profile["error"], ""
        name = self._clean(source.stem)
        if not name:
            return False, "That filename has no usable interface name in it.", ""
        target = self.path(name)
        if target.exists() and not overwrite:
            return False, ("A tunnel called " + name + " is already imported. "
                           "Remove it first, or import with --force."), ""
        try:
            self.config_dir.mkdir(parents=True, exist_ok=True)
            _write_private(target, text)
        except OSError as exc:
            return False, "Could not save that configuration: " + str(exc), ""
        note = "Imported " + name + "."
        if not profile["peers"][0].get("endpoint"):
            note += (" It has no Endpoint line, so the kill switch cannot allow the "
                     "server address for it.")
        return True, note, name

    def remove(self, name: str) -> tuple:
        name = self._clean(name)
        target = self.path(name)
        if not target.exists():
            return False, "No such configuration: " + name
        if self.status(name)["active"]:
            return False, "Stop the tunnel before removing its configuration."
        try:
            target.unlink()
        except OSError as exc:
            return False, str(exc)
        return True, "Removed " + name + "."

    # -- helpers ------------------------------------------------------------
    @staticmethod
    def _clean(name: str) -> str:
        """Only a plain interface name is accepted, never a path."""
        return re.sub(r"[^A-Za-z0-9_.-]", "", str(name or ""))

    def _exists(self, name: str) -> bool:
        return (self.config_dir / (name + ".conf")).exists()


def _write_private(path: Path, payload) -> None:
    """Write a configuration only the owner can read, atomically."""
    import tempfile

    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    data = payload.encode("utf-8") if isinstance(payload, str) else payload
    handle = tempfile.NamedTemporaryFile("wb", dir=str(path.parent),
                                         prefix=path.name + ".", suffix=".tmp",
                                         delete=False)
    try:
        handle.write(data)
        handle.flush()
        os.fsync(handle.fileno())
    finally:
        handle.close()
    try:
        os.chmod(handle.name, 0o600)
    except OSError:
        pass
    os.replace(handle.name, path)
