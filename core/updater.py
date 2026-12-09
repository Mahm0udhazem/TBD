"""Keep the definition bundle current without anyone having to ask.

The contract this exists for: with a network, definitions arrive on their own;
without one, the machine keeps working on whatever it last received and says so
instead of quietly scanning with nothing. So a failed download is recorded, not
raised, and the bundle already on disk is never removed because a fetch failed.
"""

import threading
import time
import urllib.error
import urllib.request

from core import definitions

FIRST_ATTEMPT_SECONDS = 90
DEFAULT_INTERVAL_SECONDS = 6 * 3600


class DefinitionsUpdater:
    """Downloads, verifies and installs the rolling bundle on a schedule."""

    def __init__(self, interval: int = DEFAULT_INTERVAL_SECONDS, url: str = "",
                 first_attempt: int = FIRST_ATTEMPT_SECONDS, fetch=None):
        self.interval = max(300, int(interval))
        self.url = url or definitions.DEFAULT_BUNDLE_URL
        self.first_attempt = max(0, int(first_attempt))
        self._fetch = fetch or self._download
        self._stop = threading.Event()
        self._thread = None
        self.is_running = False
        self._lock = threading.Lock()
        self.state = {
            "last_attempt": "",
            "last_result": "",
            "last_error": "",
            "version": "",
            "applied": False,
        }

    # -- one attempt --------------------------------------------------------
    def _download(self) -> bytes:
        request = urllib.request.Request(self.url, headers={
            "User-Agent": "TBD-updater/1.0",
            "Accept": "application/octet-stream",
        })
        with urllib.request.urlopen(request, timeout=60) as response:
            return response.read()

    def run_once(self) -> dict:
        """One attempt. Never raises: an offline machine is a supported state."""
        with self._lock:
            self.state["last_attempt"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        try:
            raw = self._fetch()
        except (urllib.error.URLError, OSError, TimeoutError) as exc:
            return self._finish("offline", f"no network: {exc}")
        except Exception as exc:
            return self._finish("failed", f"could not download: {exc}")

        try:
            bundle = definitions.read_bundle(raw)
        except definitions.BundleError as exc:
            return self._finish("refused", str(exc))
        version = str(bundle["manifest"].get("version") or "")
        current = definitions.status().get("version") or ""
        if version and version == current:
            return self._finish("current", f"already on {version}", version=version)

        try:
            result = definitions.install(raw)
        except definitions.BundleError as exc:
            return self._finish("refused", str(exc))
        except Exception as exc:
            return self._finish("failed", f"could not install: {exc}")
        return self._finish("installed", f"installed {result.get('version') or 'a new bundle'}",
                            version=str(result.get("version") or ""), applied=True)

    def _finish(self, result: str, message: str, version: str = "", applied: bool = False) -> dict:
        with self._lock:
            self.state.update({
                "last_result": result,
                "last_error": "" if result in ("installed", "current") else message,
                "version": version or self.state.get("version", ""),
                "applied": applied,
            })
            return dict(self.state)

    # -- lifecycle ----------------------------------------------------------
    def snapshot(self) -> dict:
        with self._lock:
            state = dict(self.state)
        state.update({
            "running": self.is_running,
            "interval_seconds": self.interval,
            "url": self.url,
            "definitions": definitions.describe(),
        })
        return state

    def start(self):
        if self.is_running or not self.url:
            return
        self.is_running = True
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True,
                                        name="TBD-DefinitionsUpdater")
        self._thread.start()

    def stop(self):
        self.is_running = False
        self._stop.set()

    def _loop(self):
        if self.first_attempt and self._stop.wait(self.first_attempt):
            return
        while not self._stop.is_set():
            try:
                self.run_once()
            except Exception:
                pass
            if self._stop.wait(self.interval):
                return
