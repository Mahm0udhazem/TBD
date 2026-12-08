"""Blocklist download with an offline cache.

The download is a manual or scheduled action, never something a shield does on
its own. Once a list is cached, matching against it works with no network at
all, which is the point: a host that loses its uplink should not lose its
blocklist too.

Sources that work without an account: Abuse.ch Feodo Tracker and URLhaus.
The parser is deliberately strict - one entry per line, comments dropped,
size capped - because a feed is untrusted input.
"""

import ipaddress
import json
import re
import time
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
            "path": str(self.cache_file),
        }

    # -- download -----------------------------------------------------------
    def sync(self, sources: list = None, timeout: int = 25) -> tuple:
        sources = [url for url in (sources or DEFAULT_SOURCES) if str(url).startswith("http")]
        if not sources:
            return False, "No source URL given.", 0
        collected = set()
        used = []
        errors = []
        for url in sources[:6]:
            ok, payload = self._fetch(url, timeout)
            if not ok:
                errors.append(f"{url}: {payload}")
                continue
            entries = parse_feed(payload)
            collected |= entries
            used.append(url)
        if not used:
            return False, "; ".join(errors) or "Nothing was downloaded.", 0
        ok, message = self._write(collected, used)
        return ok, message, len(collected)

    def _fetch(self, url: str, timeout: int) -> tuple:
        request = urllib.request.Request(url, headers={
            "User-Agent": "TBD/2.1 (+https://github.com/Mahm0udhazem/TBD)",
            "Accept": "text/plain",
        })
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                raw = response.read(MAX_BYTES + 1)
        except Exception as exc:
            return False, str(exc)
        if len(raw) > MAX_BYTES:
            return False, "The list is larger than the size cap."
        return True, raw.decode("utf-8", "replace")

    def _write(self, entries: set, sources: list) -> tuple:
        payload = {
            "version": 1,
            "last_sync": time.strftime("%Y-%m-%d %H:%M:%S"),
            "sources": sources,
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
                      "sources": sources}
        return True, f"Cached {len(entries)} entries from {len(sources)} source(s)."
