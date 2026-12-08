"""Blocklist download with an offline cache.

The download is a manual or scheduled action, never something a shield does on
its own. Once a list is cached, matching against it works with no network at
all, which is the point: a host that loses its uplink should not lose its
blocklist too.

Sources that work without an account: Abuse.ch Feodo Tracker and URLhaus.
The parser is deliberately strict - one entry per line, comments dropped,
size capped - because a feed is untrusted input.

A source that fails is reported as a failure. Since October 2026 abuse.ch file
exports answer 410 Gone without an Auth-Key, so a sync that quietly counted
"cached 5 entries from 1 source" while three sources were refusing service was
telling the user the blocklist was working when it was not. Set the key with
TBD_ABUSE_KEY or feeds.auth_key in settings; without it the sync says so.
"""

import ipaddress
import json
import re
import time
import urllib.error
import urllib.request
from pathlib import Path

from core.settings_manager import SettingsManager

DEFAULT_SOURCES = (
    "https://feodotracker.abuse.ch/downloads/ipblocklist.txt",
    "https://urlhaus.abuse.ch/downloads/text/",
)
MAX_BYTES = 8 * 1024 * 1024
MAX_ENTRIES = 200_000
DOMAIN = re.compile(r"^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,24}$")


def cache_dir() -> Path:
    return SettingsManager.CONFIG_DIR / "feeds"


def _valid_ip(text: str) -> bool:
    try:
        ipaddress.ip_network(text, strict=False)
        return True
    except ValueError:
        return False


def parse_feed(text: str) -> set:
    """Keep only well-formed addresses, networks and domains."""
    entries = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line.startswith("//"):
            continue
        token = line.split()[0].strip('"').lower()
        if not token or len(token) > 253:
            continue
        if _valid_ip(token) or DOMAIN.match(token):
            entries.add(token)
        if len(entries) >= MAX_ENTRIES:
            break
    return entries


class Feeds:
    def __init__(self, directory: Path = None):
        self.directory = Path(directory) if directory else cache_dir()
        self.cache_file = self.directory / "blocklist.json"
        self._entries = None
        self._meta = {}

    # -- cache --------------------------------------------------------------
    def load(self) -> dict:
        if self._entries is not None:
            return {"entries": self._entries, **self._meta}
        entries = set()
        meta = {"last_sync": "", "count": 0, "sources": []}
        try:
            if self.cache_file.exists():
                with open(self.cache_file, "r", encoding="utf-8") as handle:
                    data = json.load(handle)
                entries = set(data.get("entries", []))
                meta["last_sync"] = data.get("last_sync", "")
                meta["count"] = len(entries)
                meta["sources"] = list(data.get("sources", []))
                meta["failures"] = list(data.get("failures", []))
        except Exception:
            pass
        self._entries = entries
        self._meta = meta
        return {"entries": entries, **meta}

    def contains(self, address: str) -> bool:
        data = self.load()
        entries = data["entries"]
        if not entries or not address:
            return False
        address = address.lower()
        if address in entries:
            return True
        try:
            target = ipaddress.ip_address(address)
        except ValueError:
            return False
        for entry in entries:
            if "/" not in entry:
                continue
            try:
                if target in ipaddress.ip_network(entry, strict=False):
                    return True
            except ValueError:
                continue
        return False

    def status(self) -> dict:
        data = self.load()
        return {
            "last_sync": data["last_sync"],
            "count": data["count"],
            "sources": data["sources"],
            "failures": self._meta.get("failures", []),
            "auth_key_configured": bool(self._auth_key()),
            "path": str(self.cache_file),
        }

    @staticmethod
    def _auth_key() -> str:
        import os

        key = ""
        try:
            key = str((SettingsManager().settings.get("feeds") or {}).get("auth_key") or "")
        except Exception:
            key = ""
        return (key or os.environ.get("TBD_ABUSE_KEY", "")).strip()

    # -- download -----------------------------------------------------------
    def sync(self, sources: list = None, timeout: int = 25) -> tuple:
        sources = [url for url in (sources or DEFAULT_SOURCES) if str(url).startswith("http")]
        if not sources:
            return False, "No source URL given.", 0
        key = self._auth_key()
        collected = set()
        used = []
        failures = []
        for url in sources[:6]:
            ok, payload = self._fetch(url, timeout, key)
            if not ok:
                failures.append({"url": url, "error": payload})
                continue
            entries = parse_feed(payload)
            if not entries:
                failures.append({"url": url,
                                 "error": "answered but held no usable entries"})
                continue
            collected |= entries
            used.append(url)

        failed_text = "; ".join(f"{item['url']}: {item['error']}" for item in failures)
        if not used:
            return False, "No source gave usable entries. " + failed_text, 0

        previous = self.load().get("count", 0)
        if previous and len(collected) < previous / 2:
            return False, (
                f"Refusing to replace a cache of {previous} entries with "
                f"{len(collected)}: that looks like the sources broke, not like "
                f"the list shrank. Keeping the old cache. " + failed_text), 0

        ok, message = self._write(collected, used, failures)
        if failures:
            return False, message + " Failed source(s): " + failed_text, len(collected)
        return ok, message, len(collected)

    def _fetch(self, url: str, timeout: int, auth_key: str = "") -> tuple:
        headers = {
            "User-Agent": "TBD/2.1 (+https://github.com/Mahm0udhazem/TBD)",
            "Accept": "text/plain",
        }
        if auth_key:
            headers["Auth-Key"] = auth_key
        request = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read(MAX_BYTES + 1)
        except urllib.error.HTTPError as exc:
            hint = ""
            if exc.code == 410:
                hint = (" (HTTP 410 Gone: abuse.ch file exports need an Auth-Key; "
                        "set TBD_ABUSE_KEY or feeds.auth_key)")
            elif exc.code in (401, 403):
                hint = " (the source rejected the Auth-Key)"
            return False, f"HTTP {exc.code}{hint}"
        except Exception as exc:
            return False, str(exc)
        if len(raw) > MAX_BYTES:
            return False, "The list is larger than the size cap."
        return True, raw.decode("utf-8", "replace")

    def _write(self, entries: set, sources: list, failures: list = None) -> tuple:
        payload = {
            "version": 1,
            "last_sync": time.strftime("%Y-%m-%d %H:%M:%S"),
            "sources": sources,
            "failures": list(failures or []),
            "entries": sorted(entries),
        }
        try:
            self.directory.mkdir(parents=True, exist_ok=True)
            temporary = self.cache_file.with_suffix(".tmp")
            with open(temporary, "w", encoding="utf-8") as handle:
                json.dump(payload, handle)
            temporary.replace(self.cache_file)
        except Exception as exc:
            return False, "Could not write the cache: " + str(exc)
        self._entries = entries
        self._meta = {"last_sync": payload["last_sync"], "count": len(entries),
                      "sources": sources, "failures": payload["failures"]}
        return True, f"Cached {len(entries)} entries from {len(sources)} source(s)."
