"""Brute-force guard.

Reads the authentication log the host already writes, counts failures per
source address in a sliding window, and bans the address through the firewall
module. A ban is an ordinary TBD firewall rule, so it is visible in the
interface and can be lifted from there.

What it will not do
    - Ban loopback, private ranges or link-local addresses. A mistyped rule
      that locks out the administrator's own network is worse than the attack.
    - Ban without a firewall backend that can express an address rule.
    - Read a log it has no permission for. It reports that instead.

Supported log sources: journalctl (systemd), /var/log/auth.log (Debian),
/var/log/secure (RHEL family), the macOS system log, and on Windows the
Security event log (event 4625, read with wevtutil). The Windows reader needs
an elevated shell, which the guard reports instead of failing quietly.
"""

import ipaddress
import os
import re
import sys
import threading
import time
from collections import deque
from pathlib import Path

IPV4 = re.compile(r"(\d{1,3}(?:\.\d{1,3}){3})")
FAILURE_PATTERNS = (
    re.compile(r"Failed password for .* from (\d{1,3}(?:\.\d{1,3}){3})"),
    re.compile(r"Invalid user .* from (\d{1,3}(?:\.\d{1,3}){3})"),
    re.compile(r"authentication failure.*rhost=(\d{1,3}(?:\.\d{1,3}){3})"),
    re.compile(r"Connection closed by authenticating user .* (\d{1,3}(?:\.\d{1,3}){3})"),
    re.compile(r"pam_unix\(.*\): authentication failure.*rhost=(\d{1,3}(?:\.\d{1,3}){3})"),
)
PRIVATE_PREFIXES = ("10.", "127.", "192.168.", "169.254.", "0.", "255.")
SECURITY_XPATH = ("*[System[(EventID=4625) and "
                  "TimeCreated[timediff(@SystemTime) <= 300000]]]")
SECURITY_COMMAND = ("wevtutil", "qe", "Security", "/q:" + SECURITY_XPATH,
                    "/f:text", "/c:200", "/rd:true")


# Only these count as "this network". ipaddress.is_private is not used
# directly: it means "not globally routable", which includes the documentation
# ranges (203.0.113.0/24, 2001:db8::/32). Treating a documentation address as
# local would let a test address, or a spoofed one, through the guard that
# decides whether a request is answered at all.
PRIVATE_NETWORKS = tuple(ipaddress.ip_network(text) for text in (
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "::1/128",
    "fe80::/10",
    "fc00::/7",
))


def is_private(address: str) -> bool:
    """True only for an address that parses and is loopback, link-local or on
    a private network.

    This decides whether a request may be answered at all, so an empty or
    unparseable address is False. It used to be True, which was safe only
    because every caller happened to reject an empty address first. A shared
    guard must not depend on the discipline of the code that calls it.
    """
    text = str(address or "").strip()
    if not text:
        return False
    if text.lower() == "localhost":
        return True
    if text.lower().startswith("::ffff:") and "." in text:
        text = text.split(":", 3)[-1]
    try:
        target = ipaddress.ip_address(text)
    except ValueError:
        return False
    for network in PRIVATE_NETWORKS:
        if network.version == target.version and target in network:
            return True
    return False


def parse_failure(line: str) -> str:
    """Return the source address of a failed login line, or ""."""
    for pattern in FAILURE_PATTERNS:
        match = pattern.search(line)
        if match:
            return match.group(1)
    return ""


def parse_security_text(text: str) -> list:
    """Pull (time, address) pairs out of `wevtutil qe ... /f:text` output.

    Each event is a block of "Key: value" lines. The source address sits on a
    "Source Network Address:" line and is "-" when the logon had no network
    source, which is not something to ban.
    """
    events = []
    moment = ""
    for line in (text or "").splitlines():
        stripped = line.strip()
        if stripped.startswith("Date:"):
            moment = stripped.split(":", 1)[1].strip()
            continue
        if stripped.startswith("Source Network Address:"):
            address = stripped.split(":", 1)[1].strip()
            if IPV4.fullmatch(address):
                events.append((moment, address))
    return events


def detect_log_source() -> dict:
    """Pick the authentication log this host actually has."""
    if os.name == "nt":
        return {
            "kind": "windows",
            "path": "",
            "label": "Windows security log (event 4625)",
            "reason": "",
        }
    if sys.platform == "darwin":
        path = Path("/var/log/system.log")
        if path.exists() and os.access(path, os.R_OK):
            return {"kind": "file", "path": str(path), "label": str(path), "reason": ""}
        return {
            "kind": "unsupported",
            "path": "",
            "label": "system.log",
            "reason": "The system log is not readable without elevated rights.",
        }
    for candidate in ("/var/log/auth.log", "/var/log/secure"):
        path = Path(candidate)
        if path.exists() and os.access(path, os.R_OK):
            return {"kind": "file", "path": candidate, "label": candidate, "reason": ""}
    if Path("/run/systemd/system").exists():
        return {
            "kind": "journalctl",
            "path": "journalctl",
            "label": "journalctl -u ssh",
            "reason": "",
        }
    return {
        "kind": "unsupported",
        "path": "",
        "label": "none",
        "reason": "No readable authentication log was found.",
    }


class BruteForceGuard:
    def __init__(self, firewall, on_alert=None, threshold: int = 5,
                 window_minutes: int = 10, ban_minutes: int = 60, enabled: bool = True):
        self.firewall = firewall
        self.on_alert = on_alert
        self.threshold = max(2, int(threshold))
        self.window_seconds = max(1, int(window_minutes)) * 60
        self.ban_seconds = max(1, int(ban_minutes)) * 60
        self.enabled = enabled
        self.is_running = False
        self._thread = None
        self._stop = threading.Event()
        self._failures = {}
        self._bans = {}
        self._lock = threading.Lock()
        self.source = detect_log_source()
        self._offset = 0
        self._last_check = 0.0
        self._seen_events = deque(maxlen=2048)
        # A poll of a log file is one read; a poll of journalctl or wevtutil is
        # a process spawn. Spending a spawn every five seconds on a desktop is
        # real battery, so the cadence follows the cost. Five failures inside
        # ten minutes is still caught with the slower windows.
        self.poll_seconds = {
            "file": 2.0,
            "journalctl": 15.0,
            "windows": 30.0,
        }.get(self.source.get("kind"), 15.0)
        self._ipv6_noted = False
        self.errors = []

    # -- public -------------------------------------------------------------
    def start(self):
        if self.is_running or not self.enabled:
            return
        if self.source["kind"] == "unsupported":
            return
        self.is_running = True
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._loop, daemon=True, name="BruteForceGuard"
        )
        self._thread.start()

    def stop(self):
        self.is_running = False
        self._stop.set()

    def snapshot(self) -> dict:
        now = time.time()
        with self._lock:
            bans = [
                {
                    "ip": ip,
                    "count": item["count"],
                    "since": item["since"],
                    "expires": item["expires"],
                    "remaining": max(0, int(item["expires"] - now)),
                    "rule_id": item["rule_id"],
                }
                for ip, item in self._bans.items()
                if item["expires"] > now
            ]
            failures = {ip: len(hits) for ip, hits in self._failures.items() if hits}
        bans.sort(key=lambda item: item["remaining"])
        return {
            "enabled": self.enabled,
            "running": self.is_running,
            "source": self.source,
            "threshold": self.threshold,
            "poll_seconds": self.poll_seconds,
            "window_minutes": self.window_seconds // 60,
            "ban_minutes": self.ban_seconds // 60,
            "bans": bans,
            "pending": failures,
            "errors": self.errors[-3:],
        }

    def unban(self, address: str) -> tuple:
        with self._lock:
            item = self._bans.pop(address, None)
        ok = True
        message = "Ban lifted."
        if item and item.get("rule_id"):
            ok, message, _commands = self.firewall.delete_rule(item["rule_id"])
        self._log("UNBAN", f"Ban lifted for {address}")
        return ok, message

    # -- internals ----------------------------------------------------------
    def _log(self, category: str, message: str):
        if self.on_alert:
            try:
                self.on_alert(category, message, {"ip": "", "count": 0})
            except Exception:
                pass

    def _loop(self):
        self._prime()
        while not self._stop.is_set():
            try:
                for address in self._read_new_failures():
                    self._record(address)
                self._expire()
            except Exception as exc:
                self.errors.append(str(exc))
            self._stop.wait(self.poll_seconds)

    def _prime(self):
        """Start reading at the current end of the log, not the beginning."""
        if self.source["kind"] == "file":
            try:
                self._offset = Path(self.source["path"]).stat().st_size
            except Exception:
                self._offset = 0

    def _read_new_failures(self) -> list:
        if self.source["kind"] == "file":
            return self._read_file()
        if self.source["kind"] == "journalctl":
            return self._read_journal()
        if self.source["kind"] == "windows":
            return self._read_windows()
        return []

    def _read_file(self) -> list:
        path = Path(self.source["path"])
        try:
            size = path.stat().st_size
            if size < self._offset:
                self._offset = 0
            with open(path, "r", encoding="utf-8", errors="replace") as handle:
                handle.seek(self._offset)
                chunk = handle.read(262144)
                self._offset = handle.tell()
        except Exception as exc:
            self.errors.append(str(exc))
            return []
        found = []
        for line in chunk.splitlines():
            address = parse_failure(line)
            if address:
                found.append(address)
        return found

    def _read_journal(self) -> list:
        from core import spawn

        command = ["journalctl", "-u", "ssh", "-u", "sshd", "--since", "-2min",
                   "--no-pager", "-o", "cat", "-n", "400"]
        try:
            result = spawn.run(command, timeout=15)
        except Exception as exc:
            self.errors.append(str(exc))
            return []
        found = []
        for line in (result.stdout or "").splitlines():
            address = parse_failure(line)
            if address:
                found.append(address)
        return found

    def _read_windows(self) -> list:
        """Read recent 4625 events. The query window overlaps by design, so
        events already counted are skipped by their timestamp and address.

        This spawns wevtutil, which loads .NET before it answers, so it is the
        most expensive read the guard has and it is polled far less often than a
        log file that costs one read().
        """
        from core import spawn

        try:
            result = spawn.run(list(SECURITY_COMMAND), timeout=20)
        except Exception as exc:
            self.errors.append(str(exc))
            return []
        if result.returncode != 0:
            detail = (result.stderr or result.stdout or "").strip().splitlines()
            self.errors.append(
                "Reading the Security log needs an elevated shell"
                + (": " + detail[0] if detail else "")
            )
            return []
        found = []
        for moment, address in parse_security_text(result.stdout or ""):
            key = (moment, address)
            if key in self._seen_events:
                continue
            self._seen_events.append(key)
            found.append(address)
        return found

    def _record(self, address: str):
        if not address or is_private(address):
            return
        if ":" in address:
            # The firewall backends build IPv4 rules in this release. Saying so
            # once is better than a rule that silently never applies.
            if not self._ipv6_noted:
                self._ipv6_noted = True
                self.errors.append(
                    "IPv6 addresses are not banned yet: the firewall backends "
                    "build IPv4 rules only."
                )
            return
        now = time.time()
        with self._lock:
            if address in self._bans:
                return
            hits = self._failures.setdefault(address, deque())
            hits.append(now)
            while hits and now - hits[0] > self.window_seconds:
                hits.popleft()
            count = len(hits)
            if count < self.threshold:
                return
            self._failures.pop(address, None)

        if not self.firewall.capabilities().get("address_rules"):
            return
        ok, message, _commands = self.firewall.add_rule(
            "block", "in", address=address, label="bruteforce", protocol="any"
        )
        from core.firewall import rule_id as make_rule_id

        ident = make_rule_id("block", "in", "", "", "any", address)
        if not ok:
            self.errors.append(f"Could not ban {address}: {message}")
            return
        with self._lock:
            self._bans[address] = {
                "count": count,
                "since": now,
                "expires": now + self.ban_seconds,
                "rule_id": ident,
            }
        self._log("BRUTEFORCE", f"Banned {address} after {count} failed logins")

    def _expire(self):
        now = time.time()
        expired = []
        with self._lock:
            for address, item in list(self._bans.items()):
                if item["expires"] <= now:
                    expired.append((address, item))
                    self._bans.pop(address, None)
        for address, _item in expired:
            self._log("UNBAN", f"Ban expired for {address}")
