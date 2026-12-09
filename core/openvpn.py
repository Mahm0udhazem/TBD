"""OpenVPN client supervision.

TBD drives OpenVPN as a client, not as a shell one-liner: it starts the
process itself, reads the log until the tunnel reports itself up or the wait
runs out, and stops it with a signal and a deadline. Nothing here waits
forever, which is the rule the rest of TBD follows after an untimed system
command froze the window on Windows.

TBD does not ship credentials, does not pick a provider and does not decide
what gets routed. The profile is whatever the user imported, and a profile
that needs a username and password gets one stored in a private file the user
creates with `tbd vpn credentials`.

Every method that changes something returns (ok, message). The message is what
the tunnel or the operating system actually said, so a failure is readable
without opening a log by hand.
"""

from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

SUFFIXES = (".ovpn", ".conf")
UP_MARKER = "Initialization Sequence Completed"
FAIL_MARKERS = (
    "AUTH_FAILED",
    "Options error",
    "Cannot resolve host address",
    "TLS Error",
    "TLS key negotiation failed",
    "ERROR:",
    "Exiting due to fatal error",
    "Sorry, 'auth-user-pass'",
)
# Directives whose argument is a file that must travel with the profile.
FILE_DIRECTIVES = ("ca", "cert", "key", "tls-auth", "tls-crypt", "pkcs12",
                   "crl-verify", "askpass")
DEFAULT_TIMEOUT = 25.0
STOP_TIMEOUT = 10.0


def config_root() -> Path:
    """Where TBD keeps the profiles it imported."""
    try:
        from core.settings_manager import SettingsManager

        return Path(SettingsManager.CONFIG_DIR) / "vpn"
    except Exception:
        return Path.home() / ".config" / "TBD" / "vpn"


def parse_profile(text: str) -> dict:
    """Read an OpenVPN profile without trusting it.

    Only what a client needs to report and to build a kill switch is kept: the
    remotes, the device, the pushed DNS servers and the files that have to sit
    next to the profile. Certificates are recorded as present, never returned.
    """
    profile = {
        "remotes": [],
        "proto": "",
        "dev": "",
        "dns": [],
        "needs_auth": False,
        "auth_file": "",
        "files": [],
        "inline": [],
        "error": "",
    }
    inline_block = ""
    for raw in (text or "").splitlines():
        line = raw.strip()
        if inline_block:
            if line.lower() == "</" + inline_block + ">":
                profile["inline"].append(inline_block)
                inline_block = ""
            continue
        if line.startswith("<") and line.endswith(">") and not line.startswith("</"):
            inline_block = line.strip("<>").lower()
            continue
        if not line or line[0] in "#;":
            continue
        parts = line.split()
        directive = parts[0].lower()
        argument = " ".join(parts[1:]).strip().strip('"')
        if directive == "remote" and argument:
            fields = argument.split()
            host = fields[0]
            port = fields[1] if len(fields) > 1 and fields[1].isdigit() else "1194"
            proto = fields[2].lower() if len(fields) > 2 else ""
            profile["remotes"].append({"host": host, "port": port, "proto": proto})
        elif directive == "proto" and argument:
            profile["proto"] = argument.lower()
        elif directive == "dev" and argument:
            profile["dev"] = argument
        elif directive in ("dhcp-option", "pull-filter") and argument:
            fields = argument.split()
            if len(fields) >= 2 and fields[0].upper() == "DNS":
                profile["dns"].append(fields[1])
        elif directive == "auth-user-pass":
            profile["needs_auth"] = True
            profile["auth_file"] = argument
        elif directive in FILE_DIRECTIVES and argument:
            profile["files"].append(argument)
    if not profile["remotes"]:
        profile["error"] = "This profile has no 'remote' line, so there is nothing to connect to."
    return profile


def select_remote(text: str, host: str, port: str = "") -> str:
    """A copy of a profile that keeps only the remote lines for one server.

    Everything else is left exactly as it was, because the ca, cert and key
    paths are resolved next to the profile. The remotes that are not wanted are
    commented out rather than deleted, so the file still reads as the original.
    """
    out = []
    kept = False
    for raw in (text or "").splitlines():
        line = raw.split("#", 1)[0].strip()
        parts = line.split()
        if parts and parts[0].lower() == "remote" and len(parts) >= 2:
            matches = parts[1] == host and (not port or (len(parts) > 2 and parts[2] == port))
            if matches:
                kept = True
                out.append(raw)
            else:
                out.append("# " + raw)
            continue
        out.append(raw)
    if not kept:
        raise ValueError("This profile has no remote that reaches " + str(host) + ".")
    return "\n".join(out) + "\n"


def profile_is_complete(profile: dict, directory: Path = None) -> tuple:
    """True when the profile can be used as it sits on disk."""
    if profile.get("error"):
        return False, profile["error"]
    if not profile["remotes"]:
        return False, "No remote server in this profile."
    if not profile["inline"] and directory is not None:
        missing = [name for name in profile["files"]
                   if not (Path(directory) / name).exists()]
        if missing and not any(item in ("ca", "cert", "key") for item in profile["inline"]):
            return False, ("This profile points at files that are not next to it: "
                           + ", ".join(sorted(set(missing)))
                           + ". Import the folder, or inline the certificates.")
    return True, ""


def _clean(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "", str(name or ""))


def _pid_alive(pid: int) -> bool:
    """True while the process is really running, not merely unreaped.

    A child that has been signalled stays visible as a zombie until someone
    waits for it, and a status page that called a zombie "connected" would be
    wrong. So a zombie counts as gone.
    """
    if not pid or pid <= 0:
        return False
    try:
        import psutil

        if not psutil.pid_exists(pid):
            return False
        try:
            return psutil.Process(pid).status() != psutil.STATUS_ZOMBIE
        except Exception:
            return True
    except Exception:
        pass
    try:
        os.kill(pid, 0)
    except OSError:
        return False
    try:
        state = Path("/proc/" + str(pid) + "/stat").read_text(encoding="utf-8")
        return state.split(") ", 1)[1].split(" ", 1)[0] != "Z"
    except (OSError, IndexError):
        return True


def _tail(path: Path, lines: int = 8) -> str:
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace")
    except OSError:
        return ""
    return "\n".join(text.strip().splitlines()[-lines:])


def _interface_from_log(text: str) -> str:
    """The real device name, which the profile often does not know."""
    for pattern in (r"TUN/TAP device (\S+) opened",
                    r"TAP-WIN32 device \[([^\]]+)\] opened",
                    r"Wintun device \[([^\]]+)\] opened"):
        match = re.search(pattern, text or "")
        if match:
            return match.group(1)
    return ""


class OpenVPN:
    """One OpenVPN client: import, start, watch, stop."""

    def __init__(self, config_dir: Path = None, binary: str = "",
                 spawn=None, timeout: float = DEFAULT_TIMEOUT):
        self.config_dir = Path(config_dir) if config_dir else config_root()
        self._binary = str(binary or "")
        self._spawn = spawn
        self.timeout = float(timeout)
        # Handles for the processes this object started, so a stopped tunnel is
        # waited for instead of left as a zombie.
        self._children = {}
        # A profile with more than one remote is switched by starting OpenVPN
        # on a copy that names only the chosen server, kept until it goes down.
        self._selected = {}

    # -- capability ---------------------------------------------------------
    def binary(self) -> str:
        if self._binary:
            return self._binary
        found = shutil.which("openvpn")
        if found:
            return found
        if os.name == "nt":
            for candidate in (r"C:\Program Files\OpenVPN\bin\openvpn.exe",
                              r"C:\Program Files (x86)\OpenVPN\bin\openvpn.exe"):
                if Path(candidate).exists():
                    return candidate
        else:
            for candidate in ("/usr/local/sbin/openvpn", "/opt/homebrew/sbin/openvpn",
                              "/usr/sbin/openvpn"):
                if Path(candidate).exists():
                    return candidate
        return ""

    def supported(self) -> bool:
        return bool(self.binary())

    def reason(self) -> str:
        if self.supported():
            return ""
        return "The OpenVPN program is not installed."

    # -- profiles -----------------------------------------------------------
    def names(self) -> list:
        if not self.config_dir.exists():
            return []
        found = []
        try:
            for item in sorted(self.config_dir.iterdir()):
                if item.name.startswith("."):
                    continue
                if item.is_file() and item.suffix.lower() in SUFFIXES:
                    found.append(item.stem)
        except OSError:
            return []
        return found

    def servers(self, name: str) -> list:
        """Every server this profile can exit from, in the order they appear."""
        profile = self.profile(name)
        rows = []
        for item in profile.get("remotes") or []:
            host = str(item.get("host") or "")
            if not host:
                continue
            port = str(item.get("port") or "")
            rows.append({"host": host, "port": port,
                         "proto": str(item.get("proto") or ""),
                         "label": host + (":" + port if port else "")})
        return rows

    def selected_path(self, name: str, server: str = "") -> tuple:
        """(the profile file to start OpenVPN with, error)."""
        name = _clean(name)
        path = self.path(name)
        if path is None:
            return None, "No such profile: " + name
        if not server:
            return path, ""
        rows = self.servers(name)
        match = [row for row in rows if server in (row["host"], row["label"])]
        if not match:
            listed = ", ".join(row["label"] for row in rows) or "nothing"
            return None, ("This profile has no server called " + server
                          + ". It lists: " + listed + ".")
        if len(rows) == 1:
            return path, ""
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
            selected = select_remote(text, match[0]["host"], match[0]["port"])
            chosen = Path(path).with_name(".tbd-" + name + Path(path).suffix)
            chosen.write_text(selected, encoding="utf-8")
        except OSError as exc:
            return None, "Could not prepare the selected server: " + str(exc)
        except ValueError as exc:
            return None, str(exc)
        self._selected[name] = chosen
        return chosen, ""

    def _forget_selected(self, name: str) -> None:
        chosen = self._selected.pop(name, None)
        if chosen is not None:
            try:
                Path(chosen).unlink(missing_ok=True)
            except OSError:
                pass

    def path(self, name: str) -> Path:
        name = _clean(name)
        for suffix in SUFFIXES:
            candidate = self.config_dir / (name + suffix)
            if candidate.exists():
                return candidate
        return None

    def profile(self, name: str) -> dict:
        path = self.path(name)
        if path is None:
            return {"error": "No such profile: " + str(name), "remotes": [], "dns": [],
                    "files": [], "inline": [], "dev": "", "proto": "",
                    "needs_auth": False, "auth_file": ""}
        try:
            return parse_profile(path.read_text(encoding="utf-8", errors="replace"))
        except OSError as exc:
            return {"error": str(exc), "remotes": [], "dns": [], "files": [],
                    "inline": [], "dev": "", "proto": "", "needs_auth": False,
                    "auth_file": ""}

    def import_profile(self, source: Path, overwrite: bool = False) -> tuple:
        """Copy a profile (and the files it points at) into the managed folder."""
        source = Path(source)
        if not source.is_file():
            return False, "There is no file at " + str(source), ""
        if source.suffix.lower() not in SUFFIXES:
            return False, "An OpenVPN profile ends in .ovpn or .conf.", ""
        try:
            text = source.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            return False, "Could not read that profile: " + str(exc), ""
        profile = parse_profile(text)
        if profile["error"]:
            return False, profile["error"], ""
        name = _clean(source.stem)
        if not name:
            return False, "That filename has no usable name in it.", ""
        target = self.config_dir / (name + source.suffix.lower())
        if target.exists() and not overwrite:
            return False, ("A profile called " + name + " is already imported. "
                           "Remove it first, or import with --force."), ""
        try:
            self.config_dir.mkdir(parents=True, exist_ok=True)
            _write_private(target, text)
            for sibling in profile["files"]:
                origin = source.parent / sibling
                if origin.is_file():
                    _write_private(self.config_dir / Path(sibling).name, 
                                   origin.read_bytes())
        except OSError as exc:
            return False, "Could not save that profile: " + str(exc), ""
        ok, problem = profile_is_complete(profile, self.config_dir)
        if not ok:
            return True, ("Imported " + name + ", but it cannot connect yet: " + problem), name
        return True, "Imported " + name + ".", name

    def remove(self, name: str) -> tuple:
        path = self.path(name)
        if path is None:
            return False, "No such profile: " + str(name)
        status = self.status(name)
        if status["active"]:
            return False, "Stop the tunnel before removing its profile."
        try:
            path.unlink()
            for extra in (self.pid_path(name), self.log_path(name), self.credentials_path(name)):
                Path(extra).unlink(missing_ok=True)
        except OSError as exc:
            return False, str(exc)
        return True, "Removed " + name + "."

    # -- credentials --------------------------------------------------------
    def credentials_path(self, name: str) -> Path:
        return self.config_dir / (_clean(name) + ".auth")

    def store_credentials(self, name: str, username: str, password: str) -> tuple:
        if not username or not password:
            return False, "A username and a password are both needed."
        if "\n" in username or "\n" in password:
            return False, "Neither value may contain a newline."
        try:
            self.config_dir.mkdir(parents=True, exist_ok=True)
            _write_private(self.credentials_path(name), username + "\n" + password + "\n")
        except OSError as exc:
            return False, "Could not save the credentials: " + str(exc)
        return True, "Credentials stored for " + _clean(name) + "."

    # -- paths --------------------------------------------------------------
    def pid_path(self, name: str) -> Path:
        return self.config_dir / (_clean(name) + ".pid")

    def log_path(self, name: str) -> Path:
        return self.config_dir / (_clean(name) + ".log")

    # -- state --------------------------------------------------------------
    def status(self, name: str) -> dict:
        name = _clean(name)
        profile = self.profile(name)
        pid = 0
        try:
            pid = int(Path(self.pid_path(name)).read_text(encoding="utf-8").strip() or 0)
        except (OSError, ValueError):
            pid = 0
        alive = self._alive(name, pid)
        log = _tail(self.log_path(name))
        # Only the running tunnel knows its real device name. While it is down
        # the profile's "dev tun" is shown for information, and nothing may
        # build a firewall rule out of it.
        interface = _interface_from_log(log) if alive else profile.get("dev", "")
        entry = {
            "name": name,
            "kind": "openvpn",
            "active": alive,
            "pid": pid if alive else 0,
            "interface": interface,
            "dns": list(profile.get("dns", [])),
            "endpoints": [dict(item, ip=item.get("ip", "")) for item in profile.get("remotes", [])],
            "peers": [],
            "peers_available": False,
            "needs_auth": bool(profile.get("needs_auth")),
            "has_credentials": Path(self.credentials_path(name)).exists(),
            "error": "",
            "detail": "",
            "log_tail": log,
        }
        if not self.supported():
            entry["error"] = self.reason()
        elif profile.get("error"):
            entry["error"] = profile["error"]
        elif alive:
            entry["detail"] = "OpenVPN is running as pid " + str(pid) + "."
        else:
            entry["detail"] = "Not running."
        return entry

    def snapshot(self) -> dict:
        return {
            "supported": self.supported(),
            "reason": self.reason(),
            "config_dir": str(self.config_dir),
            "tunnels": [self.status(name) for name in self.names()],
        }

    # -- lifecycle ----------------------------------------------------------
    def up(self, name: str, timeout: float = None, server: str = "") -> tuple:
        name = _clean(name)
        path, error = self.selected_path(name, server)
        if path is None:
            return False, error
        if not self.supported():
            return False, self.reason()
        current = self.status(name)
        if current["active"]:
            return True, "Tunnel " + name + " is already up."
        profile = parse_profile(path.read_text(encoding="utf-8", errors="replace"))
        if profile.get("error"):
            return False, profile["error"]
        if profile.get("needs_auth") and not Path(self.credentials_path(name)).exists():
            return False, ("This profile asks for a username and password. Run "
                           "`tbd vpn credentials " + name + "` first, then connect again.")
        command = self.command(name, path)
        try:
            self.config_dir.mkdir(parents=True, exist_ok=True)
            Path(self.log_path(name)).write_text("", encoding="utf-8")
        except OSError as exc:
            return False, "Could not prepare the log: " + str(exc)
        try:
            process = self._start(command)
            if process is not None:
                self._children[name] = process
        except FileNotFoundError:
            return False, "The OpenVPN program could not be started: " + command[0]
        except Exception as exc:
            return False, "OpenVPN could not be started: " + str(exc)

        deadline = time.monotonic() + float(timeout or self.timeout)
        while time.monotonic() < deadline:
            if process is not None and process.poll() is not None:
                log = _tail(self.log_path(name))
                return False, self._explain_exit(name, process.returncode, log)
            log = _tail(self.log_path(name), 40)
            if UP_MARKER in log:
                interface = _interface_from_log(log)
                note = "Tunnel " + name + " is up"
                if interface:
                    note += " on " + interface
                if profile.get("dns"):
                    note += ", DNS " + ", ".join(profile["dns"])
                return True, note + "."
            for marker in FAIL_MARKERS:
                if marker in log:
                    self._stop(name)
                    return False, self._first_line_with(log, marker)
            time.sleep(0.2)
        self._stop(name)
        return False, ("OpenVPN did not finish connecting within "
                       + str(int(float(timeout or self.timeout))) + " s, so it was stopped. "
                       + (self._last_line(name) or "The log is empty."))

    def command(self, name: str, path: Path = None) -> list:
        """The exact command line, in the order OpenVPN wants it."""
        path = Path(path or self.path(name))
        command = [
            self.binary(),
            "--config", str(path),
            "--cd", str(path.parent),
            "--log", str(self.log_path(name)),
            "--writepid", str(self.pid_path(name)),
            "--connect-timeout", "10",
            "--connect-retry-max", "1",
            "--auth-nocache",
            "--verb", "3",
        ]
        credentials = Path(self.credentials_path(name))
        if credentials.exists():
            command += ["--auth-user-pass", str(credentials)]
        return command

    def down(self, name: str, timeout: float = STOP_TIMEOUT) -> tuple:
        name = _clean(name)
        if self.path(name) is None:
            return False, "No such profile: " + name
        pid = 0
        try:
            pid = int(Path(self.pid_path(name)).read_text(encoding="utf-8").strip() or 0)
        except (OSError, ValueError):
            pid = 0
        if not self._alive(name, pid):
            self._children.pop(name, None)
            Path(self.pid_path(name)).unlink(missing_ok=True)
            self._forget_selected(name)
            return True, "Tunnel " + name + " is already down."
        stopped = self._stop(name, pid=pid, timeout=timeout)
        if stopped:
            self._forget_selected(name)
            return True, "Tunnel " + name + " is down."
        return False, ("OpenVPN did not exit after "
                       + str(int(timeout)) + " s and was killed. "
                       + (self._last_line(name) or ""))

    # -- process ------------------------------------------------------------
    def _start(self, command: list):
        if self._spawn is not None:
            return self._spawn(command)
        from core import spawn

        kwargs = {"close_fds": True}
        if os.name != "nt":
            # Its own session, so the tunnel outlives the window that started it.
            kwargs["start_new_session"] = True
        return spawn.popen(command, **kwargs)

    def _alive(self, name: str, pid: int) -> bool:
        handle = self._children.get(name)
        if handle is not None:
            if handle.poll() is not None:
                self._children.pop(name, None)
                return False
            return True
        return _pid_alive(pid)

    def _stop(self, name: str, pid: int = 0, timeout: float = STOP_TIMEOUT) -> bool:
        handle = self._children.pop(name, None)
        if handle is not None:
            if handle.poll() is None:
                try:
                    handle.terminate()
                    handle.wait(timeout=float(timeout))
                except subprocess.TimeoutExpired:
                    handle.kill()
                    try:
                        handle.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        return False
                except Exception:
                    return False
            Path(self.pid_path(name)).unlink(missing_ok=True)
            return True

        if not pid:
            try:
                pid = int(Path(self.pid_path(name)).read_text(encoding="utf-8").strip() or 0)
            except (OSError, ValueError):
                pid = 0
        if not _pid_alive(pid):
            Path(self.pid_path(name)).unlink(missing_ok=True)
            return True
        try:
            os.kill(pid, signal.SIGTERM)
        except OSError:
            pass
        deadline = time.monotonic() + float(timeout)
        while time.monotonic() < deadline:
            if not _pid_alive(pid):
                Path(self.pid_path(name)).unlink(missing_ok=True)
                return True
            time.sleep(0.1)
        try:
            os.kill(pid, getattr(signal, "SIGKILL", signal.SIGTERM))
        except OSError:
            pass
        time.sleep(0.2)
        still = _pid_alive(pid)
        if not still:
            Path(self.pid_path(name)).unlink(missing_ok=True)
        return not still

    # -- messages -----------------------------------------------------------
    def _last_line(self, name: str) -> str:
        log = _tail(self.log_path(name), 1)
        return log.strip()

    @staticmethod
    def _first_line_with(log: str, marker: str) -> str:
        for line in (log or "").splitlines():
            if marker in line:
                return line.strip()
        return marker

    def _explain_exit(self, name: str, code, log: str) -> str:
        for marker in FAIL_MARKERS:
            if marker in log:
                return self._first_line_with(log, marker)
        last = (log or "").strip().splitlines()
        detail = last[-1].strip() if last else "no output"
        return ("OpenVPN exited with code " + str(code) + " before the tunnel came up: "
                + detail)


def _write_private(path: Path, payload) -> None:
    """Write a file only the owner can read, atomically."""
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
