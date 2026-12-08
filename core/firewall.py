"""Firewall control for TBD.

TBD manages its own rules and nothing else. Every rule it creates carries a
generated id, so the list can be rebuilt from the operating system after a
restart, and so a rule TBD did not create is never listed, changed or deleted.

Backends
    Windows   PowerShell NetSecurity cmdlets. JSON output, so the parsing does
              not depend on the language of the operating system.
    Linux     iptables, inside two chains TBD owns (TBD-IN and TBD-OUT). The
              chains end in RETURN, so traffic TBD does not block continues to
              whatever else the host runs, ufw and firewalld included.
    macOS     a pf anchor named "tbd", loaded from /etc/pf.anchors/tbd.

Block rules work on every backend. Allow rules only mean something where the
default policy is to block, which is the normal case on Windows; on Linux and
macOS TBD reports that allow rules are not supported rather than writing a
rule that does nothing.

Every method that changes something returns (ok, message, commands) where
commands is the exact command line that was run, or would be run in dry-run
mode. The interface shows that command before it applies a rule.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

RULE_PREFIX = "TBD-"
RULE_GROUP = "TBD Firewall"
CHAIN_IN = "TBD-IN"
CHAIN_OUT = "TBD-OUT"
PF_ANCHOR = "tbd"
PF_FILE = Path("/etc/pf.anchors/tbd")
CACHE_SECONDS = 4.0

DIRECTIONS = ("in", "out")
ACTIONS = ("block", "allow")
PROTOCOLS = ("tcp", "udp", "any")


# ---------------------------------------------------------------- helpers ---

def valid_port(value: str) -> bool:
    """True for "", "8080", "8000-8010"."""
    if value in ("", None):
        return True
    text = str(value).strip()
    if re.fullmatch(r"\d{1,5}", text):
        return 1 <= int(text) <= 65535
    match = re.fullmatch(r"(\d{1,5})-(\d{1,5})", text)
    return bool(match) and 1 <= int(match.group(1)) <= int(match.group(2)) <= 65535


def valid_address(value: str) -> bool:
    """True for "", an IPv4/IPv6 literal, or a CIDR block."""
    if value in ("", None):
        return True
    text = str(value).strip()
    if "/" in text:
        text, _, bits = text.partition("/")
        if not bits.isdigit():
            return False
    if re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", text):
        return all(0 <= int(part) <= 255 for part in text.split("."))
    return bool(re.fullmatch(r"[0-9a-fA-F:]{2,39}", text))


def rule_id(action: str, direction: str, program: str = "", port: str = "",
            protocol: str = "tcp", address: str = "") -> str:
    """Stable id for one rule, so the same rule is never added twice."""
    parts = [action, direction, program or "-", port or "-",
             protocol or "any", address or "-"]
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()[:10]


def _program_key(path: str) -> str:
    """Compare programs case-insensitively on Windows, exactly elsewhere."""
    text = str(path or "").strip().strip('"')
    if not text:
        return ""
    if os.name == "nt":
        return text.lower().replace("/", "\\")
    return text


def program_key(path: str) -> str:
    """The normalized form used to compare program paths across platforms."""
    return _program_key(path)


def _ps_quote(text: str) -> str:
    """Single-quote a value for PowerShell, escaping embedded quotes."""
    return "'" + str(text).replace("'", "''") + "'"


def is_root() -> bool:
    if os.name == "nt":
        try:
            import ctypes

            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    try:
        return os.geteuid() == 0
    except Exception:
        return False


class Runner:
    """Runs a command, or records it when the caller asked for a dry run."""

    def __init__(self, dry_run: bool = False):
        self.dry_run = dry_run
        self.history: list[list[str]] = []

    def run(self, command: list, timeout: int = 25) -> tuple[int, str]:
        self.history.append(list(command))
        # A service that runs for weeks would otherwise keep every command it
        # ever issued in memory.
        if len(self.history) > 500:
            del self.history[:100]
        if self.dry_run:
            return 0, ""
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout,
                creationflags=(subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0),
            )
            output = (result.stdout or "") + (result.stderr or "")
            return result.returncode, output.strip()
        except FileNotFoundError:
            return 127, "Command not available: " + command[0]
        except subprocess.TimeoutExpired:
            return 124, "Command timed out: " + " ".join(command)
        except Exception as exc:  # pragma: no cover - defensive
            return 1, str(exc)

    @staticmethod
    def preview(command: list) -> str:
        return " ".join(
            f'"{part}"' if " " in str(part) else str(part) for part in command
        )


def detect_backend() -> str:
    forced = os.environ.get("TBD_FIREWALL_BACKEND", "").strip().lower()
    # "none" is an honest override: it says "act as if this host had no
    # backend", which is what the tests and a demo run need on a machine that
    # does have iptables installed.
    if forced in ("powershell", "iptables", "pf", "none"):
        return forced
    if os.name == "nt":
        return "powershell"
    if sys.platform == "darwin":
        return "pf"
    if shutil.which("iptables"):
        return "iptables"
    return "none"


# --------------------------------------------------------------- firewall ---

class Firewall:
    """Read and change the host firewall, TBD rules only."""

    def __init__(self, runner: Runner = None):
        self.runner = runner or Runner()
        self.backend = detect_backend()
        self._lock = threading.Lock()
        self._state: dict = {}
        self._state_at = 0.0

    # -- capabilities -------------------------------------------------------
    def capabilities(self) -> dict:
        return {
            "backend": self.backend,
            "available": self.backend != "none",
            "program_rules": self.backend == "powershell",
            "allow_rules": self.backend == "powershell",
            "port_rules": self.backend in ("powershell", "iptables", "pf"),
            "address_rules": self.backend in ("powershell", "iptables", "pf"),
            "toggle": self.backend in ("powershell", "iptables", "pf"),
            "dry_run": self.runner.dry_run,
        }

    # -- state --------------------------------------------------------------
    def state(self, refresh: bool = False) -> dict:
        with self._lock:
            fresh = time.monotonic() - self._state_at < CACHE_SECONDS
            if self._state and fresh and not refresh:
                return dict(self._state)
            try:
                if self.backend == "powershell":
                    state = self._state_windows()
                elif self.backend == "iptables":
                    state = self._state_iptables()
                elif self.backend == "pf":
                    state = self._state_pf()
                else:
                    state = self._empty_state(
                        "No supported firewall found on this system."
                    )
            except Exception as exc:  # pragma: no cover - defensive
                state = self._empty_state(f"Could not read firewall state: {exc}")
            state.update(self.capabilities())
            state["can_edit"] = is_root()
            self._state = state
            self._state_at = time.monotonic()
            return dict(state)

    def _empty_state(self, warning: str = "") -> dict:
        return {
            "backend": self.backend,
            "enabled": False,
            "detail": warning,
            "warning": "",
            "rules": [],
            "profiles": [],
            "default_policy": {},
            "can_edit": is_root(),
        }

    # -- public changes -----------------------------------------------------
    def add_rule(self, action: str, direction: str, program: str = "", port: str = "",
                 protocol: str = "tcp", address: str = "", label: str = "") -> tuple:
        action = (action or "").lower().strip()
        direction = (direction or "").lower().strip()
        protocol = (protocol or "tcp").lower().strip()
        port = str(port or "").strip()
        address = str(address or "").strip()
        program = str(program or "").strip().strip('"')

        if action not in ACTIONS:
            return False, "Unknown action.", []
        if direction not in DIRECTIONS:
            return False, "Unknown direction.", []
        if protocol not in PROTOCOLS:
            return False, "Unknown protocol.", []
        if not valid_port(port):
            return False, "Port must be 1-65535, or a range such as 8000-8010.", []
        if not valid_address(address):
            return False, "Address must be an IP address or a CIDR block.", []
        if not (program or port or address):
            return False, "Give a program, a port or an address.", []
        if program and not self.capabilities()["program_rules"]:
            return False, ("This firewall can only be controlled by port and address, "
                           "not per program."), []
        if action == "allow" and not self.capabilities()["allow_rules"]:
            return False, ("Allow rules are only meaningful where the default policy "
                           "is to block. This backend supports block rules."), []
        if not is_root() and not self.runner.dry_run:
            return False, "Administrator or root privileges are required.", []

        ident = rule_id(action, direction, program, port, protocol, address)
        label = (label or "").strip()[:60]
        if self.backend == "powershell":
            commands = self._windows_add(ident, action, direction, program, port,
                                         protocol, address, label)
        elif self.backend == "iptables":
            commands = self._iptables_add(ident, direction, port, protocol,
                                          address, label)
        elif self.backend == "pf":
            commands = self._pf_add(ident, direction, port, protocol, address, label)
        else:
            return False, "No supported firewall found on this system.", []

        ok, message = self._execute(commands)
        self._state_at = 0.0
        return ok, message, commands

    def delete_rule(self, ident: str) -> tuple:
        ident = (ident or "").strip()
        if not ident:
            return False, "No rule id given.", []
        if not is_root() and not self.runner.dry_run:
            return False, "Administrator or root privileges are required.", []
        if self.backend == "powershell":
            commands = [[
                "powershell", "-NoProfile", "-NonInteractive", "-Command",
                f"Remove-NetFirewallRule -DisplayName {_ps_quote(RULE_PREFIX + ident)} "
                "-ErrorAction Stop | Out-Null; 'removed'",
            ]]
        elif self.backend == "iptables":
            commands = self._iptables_delete(ident)
            if commands is None:
                return False, "Rule not found.", []
        elif self.backend == "pf":
            commands = self._pf_delete(ident)
            if commands is None:
                return False, "Rule not found.", []
        else:
            return False, "No supported firewall found on this system.", []

        ok, message = self._execute(commands)
        self._state_at = 0.0
        return ok, message, commands

    def set_enabled(self, enabled: bool) -> tuple:
        if not is_root() and not self.runner.dry_run:
            return False, "Administrator or root privileges are required.", []
        if self.backend == "powershell":
            state = "True" if enabled else "False"
            commands = [[
                "powershell", "-NoProfile", "-NonInteractive", "-Command",
                f"Set-NetFirewallProfile -All -Enabled {state}; 'ok'",
            ]]
        elif self.backend == "iptables":
            commands = []
            for chain, target in (("INPUT", CHAIN_IN), ("OUTPUT", CHAIN_OUT)):
                if enabled:
                    commands.append(["iptables", "-C", chain, "-j", target])
                    commands.append(["iptables", "-I", chain, "1", "-j", target])
                else:
                    commands.append(["iptables", "-D", chain, "-j", target])
        elif self.backend == "pf":
            if enabled:
                commands = [["pfctl", "-e"], ["pfctl", "-a", PF_ANCHOR, "-f", str(PF_FILE)]]
            else:
                commands = [["pfctl", "-d"]]
        else:
            return False, "No supported firewall found on this system.", []

        if self.backend == "iptables":
            # The check above is allowed to fail; run the rest either way.
            results = []
            for command in commands:
                if command[1] == "-C":
                    self.runner.run(command)
                    continue
                results.append(self.runner.run(command))
            ok = any(code == 0 for code, _ in results) or self.runner.dry_run
            message = "Firewall " + ("enabled." if enabled else "disabled.")
            self._state_at = 0.0
            return bool(ok), message, commands

        ok, message = self._execute(commands)
        self._state_at = 0.0
        return ok, message, commands

    # -- convenience --------------------------------------------------------
    def block_program(self, program: str, label: str = "") -> tuple:
        return self.add_rule("block", "out", program=program, label=label)

    def unblock_program(self, program: str) -> tuple:
        target = _program_key(program)
        removed = []
        for rule in self.state(refresh=True).get("rules", []):
            if rule.get("action") == "block" and _program_key(rule.get("program")) == target:
                ok, _message, commands = self.delete_rule(rule["id"])
                if ok:
                    removed.extend(commands)
        if not removed:
            return False, "No TBD rule blocks that program.", []
        return True, "Rule removed.", removed

    def blocked_programs(self) -> set:
        """Programs with a block rule, as normalized keys.

        One read of the cached state, so a caller that checks a whole process
        table does not shell out once per process.
        """
        programs = set()
        for rule in self.state().get("rules", []):
            if rule.get("action") != "block":
                continue
            key = _program_key(rule.get("program"))
            if key:
                programs.add(key)
        return programs

    def is_program_blocked(self, program: str) -> bool:
        target = _program_key(program)
        if not target:
            return False
        return target in self.blocked_programs()

    # -- execution ----------------------------------------------------------
    def _execute(self, commands: list) -> tuple:
        """Run each command; the first failure stops the sequence."""
        for command in commands:
            code, output = self.runner.run(command)
            if code != 0:
                return False, output or f"Command failed: {Runner.preview(command)}"
        return True, "Applied."

    # -- Windows ------------------------------------------------------------
    def _state_windows(self) -> dict:
        code, output = self.runner.run([
            "powershell", "-NoProfile", "-NonInteractive", "-Command",
            "Get-NetFirewallProfile | Select-Object Name,Enabled | ConvertTo-Json -Compress",
        ])
        profiles = []
        if code == 0 and output.strip():
            import json

            try:
                data = json.loads(output)
            except Exception:
                data = []
            if isinstance(data, dict):
                data = [data]
            for item in data:
                profiles.append({
                    "name": str(item.get("Name", "")),
                    "enabled": bool(item.get("Enabled")),
                })

        script = (
            "Get-NetFirewallRule -Group '" + RULE_GROUP + "' -ErrorAction SilentlyContinue | "
            "Where-Object { $_.DisplayName -like '" + RULE_PREFIX + "*' } | "
            "ForEach-Object { "
            "$app = $_ | Get-NetFirewallApplicationFilter; "
            "$addr = $_ | Get-NetFirewallAddressFilter; "
            "$port = $_ | Get-NetFirewallPortFilter; "
            "[pscustomobject]@{ "
            "Name = $_.DisplayName; "
            "Direction = [string]$_.Direction; "
            "Action = [string]$_.Action; "
            "Enabled = [string]$_.Enabled; "
            "Program = [string]$app.Program; "
            "Remote = (@($addr.RemoteAddress) -join ','); "
            "Port = [string]$port.LocalPort; "
            "Protocol = [string]$port.Protocol } } | ConvertTo-Json -Compress"
        )
        code, output = self.runner.run([
            "powershell", "-NoProfile", "-NonInteractive", "-Command", script,
        ])
        rules = []
        if code == 0 and output.strip():
            import json

            try:
                data = json.loads(output)
            except Exception:
                data = []
            if isinstance(data, dict):
                data = [data]
            for item in data:
                name = str(item.get("Name", ""))
                ident = name[len(RULE_PREFIX):] if name.startswith(RULE_PREFIX) else name
                protocol = str(item.get("Protocol", "") or "").lower()
                port = str(item.get("Port", "") or "")
                rules.append({
                    "id": ident,
                    "action": str(item.get("Action", "")).lower(),
                    "direction": ("in" if str(item.get("Direction", "")).lower().startswith("in")
                                  else "out"),
                    "program": str(item.get("Program") or ""),
                    "port": "" if port in ("Any", "") else port,
                    "protocol": protocol if protocol in ("tcp", "udp") else "any",
                    "address": str(item.get("Remote") or "").replace("Any", ""),
                    "label": "",
                    "enabled": str(item.get("Enabled", "True")).lower() != "false",
                    "backend": self.backend,
                })
        enabled = any(profile["enabled"] for profile in profiles)
        return {
            "backend": self.backend,
            "enabled": enabled,
            "detail": "Windows Defender Firewall: " + (
                ", ".join(
                    f"{p['name']} {'on' if p['enabled'] else 'off'}" for p in profiles
                ) or "profiles not readable"
            ),
            "warning": "" if profiles else "Firewall profiles could not be read.",
            "rules": rules,
            "profiles": profiles,
            "default_policy": {"in": "block", "out": "allow"},
        }

    def _windows_add(self, ident, action, direction, program, port, protocol,
                     address, label) -> list:
        parts = [
            "New-NetFirewallRule",
            f"-DisplayName {_ps_quote(RULE_PREFIX + ident)}",
            f"-Group {_ps_quote(RULE_GROUP)}",
            f"-Direction {'Inbound' if direction == 'in' else 'Outbound'}",
            f"-Action {'Block' if action == 'block' else 'Allow'}",
            "-Enabled True",
        ]
        if program:
            parts.append(f"-Program {_ps_quote(program)}")
        if port:
            parts.append(f"-LocalPort {_ps_quote(port)}")
        if protocol != "any":
            parts.append(f"-Protocol {protocol.upper()}")
        if address:
            target = "-RemoteAddress" if direction == "out" else "-LocalAddress"
            parts.append(f"{target} {_ps_quote(address)}")
        if label:
            parts.append(f"-Description {_ps_quote('TBD: ' + label)}")
        script = " ".join(parts) + " | Out-Null; 'added'"
        return [["powershell", "-NoProfile", "-NonInteractive", "-Command", script]]

    # -- Linux --------------------------------------------------------------
    def _chain_exists(self, chain: str) -> bool:
        if self.runner.dry_run:
            # Nothing was executed, so preview the full sequence instead of
            # guessing that the chain is already there.
            return False
        code, _ = self.runner.run(["iptables", "-n", "-L", chain])
        return code == 0

    def _jump_present(self, chain: str, target: str) -> bool:
        code, _ = self.runner.run(["iptables", "-C", chain, "-j", target])
        return code == 0

    def _ensure_chain(self, chain: str) -> list:
        if self._chain_exists(chain):
            return []
        return [
            ["iptables", "-N", chain],
            ["iptables", "-A", chain, "-j", "RETURN"],
        ]

    def _state_iptables(self) -> dict:
        for chain in (CHAIN_IN, CHAIN_OUT):
            self._ensure_chain(chain)

        rules = []
        for direction, chain in (("in", CHAIN_IN), ("out", CHAIN_OUT)):
            code, output = self.runner.run(["iptables", "-S", chain])
            if code != 0:
                continue
            for line in output.splitlines():
                parsed = self._parse_iptables_rule(line, direction)
                if parsed:
                    rules.append(parsed)

        in_jump = self._jump_present("INPUT", CHAIN_IN)
        out_jump = self._jump_present("OUTPUT", CHAIN_OUT)

        code, output = self.runner.run(["iptables", "-S", "INPUT"])
        policy_in = "unknown"
        for line in output.splitlines():
            if line.startswith("-P INPUT"):
                policy_in = line.split()[-1].lower()
        code, output = self.runner.run(["iptables", "-S", "OUTPUT"])
        policy_out = "unknown"
        for line in output.splitlines():
            if line.startswith("-P OUTPUT"):
                policy_out = line.split()[-1].lower()

        active = in_jump or out_jump
        detail = (
            "TBD chains are hooked into INPUT and OUTPUT."
            if active else
            "TBD chains exist but are not hooked in, so they are not filtering."
        )
        warning = ""
        if shutil.which("ufw") and Path("/etc/ufw").exists():
            warning = ("ufw is installed. TBD inserts its own chains at the top of "
                       "INPUT and OUTPUT and returns all other traffic to ufw.")
        elif shutil.which("firewall-cmd"):
            warning = ("firewalld is installed. TBD uses its own iptables chains "
                       "alongside it.")
        return {
            "backend": self.backend,
            "enabled": active,
            "detail": detail,
            "warning": warning,
            "rules": rules,
            "profiles": [
                {"name": "input", "enabled": in_jump},
                {"name": "output", "enabled": out_jump},
            ],
            "default_policy": {"in": policy_in, "out": policy_out},
        }

    @staticmethod
    def _parse_iptables_rule(line: str, direction: str) -> dict:
        if not line.startswith("-A "):
            return {}
        tokens = line.split()
        target = ""
        port = ""
        protocol = "any"
        address = ""
        comment = ""
        index = 0
        while index < len(tokens):
            token = tokens[index]
            if token == "-j" and index + 1 < len(tokens):
                target = tokens[index + 1]
            elif token in ("--dport", "--dports") and index + 1 < len(tokens):
                port = tokens[index + 1]
            elif token == "-p" and index + 1 < len(tokens):
                protocol = tokens[index + 1]
            elif token in ("-s", "--source", "-d", "--destination") and index + 1 < len(tokens):
                address = tokens[index + 1]
            elif token == "--comment" and index + 1 < len(tokens):
                comment = tokens[index + 1]
                if comment.startswith('"') and not comment.endswith('"'):
                    # iptables quotes a comment that contains spaces
                    collected = [comment[1:]]
                    index += 1
                    while index + 1 < len(tokens):
                        nxt = tokens[index + 1]
                        if nxt.endswith('"'):
                            collected.append(nxt[:-1])
                            index += 1
                            break
                        collected.append(nxt)
                        index += 1
                    comment = " ".join(collected)
                else:
                    comment = comment.strip('"')
            index += 1
        if target == "RETURN":
            return {}
        if not comment.startswith("tbd:"):
            return {}
        body = comment[len("tbd:"):]
        ident, _, label = body.partition(" ")
        return {
            "id": ident,
            "action": "block" if target in ("DROP", "REJECT") else "allow",
            "direction": direction,
            "program": "",
            "port": port,
            "protocol": protocol,
            "address": "" if address in ("0.0.0.0/0", "::/0") else address,
            "label": label,
            "enabled": True,
            "backend": "iptables",
        }

    def _iptables_add(self, ident, direction, port, protocol, address, label) -> list:
        chain = CHAIN_IN if direction == "in" else CHAIN_OUT
        commands = self._ensure_chain(chain)
        commands.append(["iptables", "-C", "INPUT", "-j", CHAIN_IN])
        commands.append(["iptables", "-I", "INPUT", "1", "-j", CHAIN_IN])
        if direction == "out":
            commands.append(["iptables", "-C", "OUTPUT", "-j", CHAIN_OUT])
            commands.append(["iptables", "-I", "OUTPUT", "1", "-j", CHAIN_OUT])
        rule = ["iptables", "-A", chain]
        if protocol != "any":
            rule += ["-p", protocol]
        if address:
            rule += ["-s" if direction == "in" else "-d", address]
        if port:
            rule += ["--dport", port]
        rule += ["-m", "comment", "--comment", f"tbd:{ident} {label}".strip(),
                 "-j", "DROP"]
        commands.append(rule)
        return commands

    def _iptables_delete(self, ident) -> list:
        for chain in (CHAIN_IN, CHAIN_OUT):
            code, output = self.runner.run(["iptables", "-S", chain])
            if code != 0:
                continue
            for line in output.splitlines():
                if f"tbd:{ident}" not in line:
                    continue
                tokens = line.split()
                if tokens[0] != "-A":
                    continue
                return [["iptables", "-D"] + tokens[1:]]
        return None

    # -- macOS --------------------------------------------------------------
    def _state_pf(self) -> dict:
        code, output = self.runner.run(["pfctl", "-s", "info"])
        enabled = "Status: Enabled" in output
        rules = []
        if PF_FILE.exists():
            try:
                for line in PF_FILE.read_text(encoding="utf-8").splitlines():
                    parsed = self._parse_pf_rule(line)
                    if parsed:
                        rules.append(parsed)
            except Exception:
                pass
        anchor_loaded = self._pf_anchor_referenced()
        warning = ""
        if not anchor_loaded:
            warning = ("/etc/pf.conf does not load the tbd anchor yet. Add the two "
                       "lines from docs/FIREWALL.md once and the rules survive reboot.")
        return {
            "backend": self.backend,
            "enabled": enabled,
            "detail": "pf is " + ("enabled." if enabled else "disabled."),
            "warning": warning,
            "rules": rules,
            "profiles": [{"name": "pf", "enabled": enabled}],
            "default_policy": {},
        }

    def _pf_anchor_referenced(self) -> bool:
        try:
            text = Path("/etc/pf.conf").read_text(encoding="utf-8")
        except Exception:
            return False
        return "anchor \"tbd\"" in text or "anchor tbd" in text

    @staticmethod
    def _parse_pf_rule(line: str) -> dict:
        if "# tbd:" not in line:
            return {}
        body, _, comment = line.partition("# tbd:")
        ident, _, label = comment.partition(" ")
        tokens = body.split()
        direction = "out" if "out" in tokens else "in"
        port = ""
        if "port" in tokens:
            index = tokens.index("port")
            if index + 1 < len(tokens):
                port = tokens[index + 1]
        protocol = "any"
        if "proto" in tokens:
            index = tokens.index("proto")
            if index + 1 < len(tokens):
                protocol = tokens[index + 1]
        return {
            "id": ident,
            "action": "block" if "block" in tokens else "pass",
            "direction": direction,
            "program": "",
            "port": port,
            "protocol": protocol,
            "address": "",
            "label": label,
            "enabled": True,
            "backend": "pf",
        }

    def _pf_add(self, ident, direction, port, protocol, address, label) -> list:
        parts = ["block", "drop", direction]
        if protocol != "any":
            parts += ["proto", protocol]
        parts += ["from", "any", "to", address or "any"]
        if port:
            parts += ["port", port]
        line = " ".join(parts) + f" # tbd:{ident} {label}".rstrip()
        return [
            ["sh", "-c", f"mkdir -p /etc/pf.anchors && touch {PF_FILE}"],
            ["sh", "-c", f"printf '%s\\n' {_sh_quote(line)} >> {PF_FILE}"],
            ["pfctl", "-a", PF_ANCHOR, "-f", str(PF_FILE)],
        ]

    def _pf_delete(self, ident) -> list:
        if not PF_FILE.exists():
            return None
        try:
            lines = PF_FILE.read_text(encoding="utf-8").splitlines()
        except Exception:
            return None
        keep = [line for line in lines if f"# tbd:{ident}" not in line]
        if len(keep) == len(lines):
            return None
        payload = "\n".join(keep) + ("\n" if keep else "")
        return [
            ["sh", "-c", f"printf '%s' {_sh_quote(payload)} > {PF_FILE}"],
            ["pfctl", "-a", PF_ANCHOR, "-f", str(PF_FILE)],
        ]


def _sh_quote(text: str) -> str:
    return "'" + str(text).replace("'", "'\\''") + "'"
