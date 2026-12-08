"""Telegram alerting.

Off by default. This is the only part of TBD that sends anything off the host,
so it is opt-in, it carries the alert text only, and it never blocks a shield:
messages go through a small queue with a rate limit, and a failure is logged
once instead of retried forever.
"""

import json
import queue
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

API = "https://api.telegram.org/bot{token}/sendMessage"
MIN_INTERVAL = 3.0
MAX_QUEUE = 100


class TelegramAlerter:
    def __init__(self, token: str = "", chat_id: str = "", enabled: bool = False):
        self.token = (token or "").strip()
        self.chat_id = (chat_id or "").strip()
        self.enabled = bool(enabled)
        self._queue = queue.Queue(maxsize=MAX_QUEUE)
        self._thread = None
        self._stop = threading.Event()
        self.sent = 0
        self.failed = 0
        self.last_error = ""
        if self.enabled:
            self.start()

    # -- configuration ------------------------------------------------------
    def configure(self, token: str = None, chat_id: str = None, enabled: bool = None):
        if token is not None:
            self.token = (token or "").strip()
        if chat_id is not None:
            self.chat_id = (chat_id or "").strip()
        if enabled is not None:
            self.enabled = bool(enabled)
        if self.enabled:
            self.start()
        else:
            self.stop()

    def ready(self) -> bool:
        return bool(self.enabled and self.token and self.chat_id)

    # -- queue --------------------------------------------------------------
    def start(self):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True,
                                        name="TelegramAlerter")
        self._thread.start()

    def stop(self):
        self._stop.set()

    def notify(self, text: str):
        """Queue an alert. Never raises and never blocks the caller."""
        if not self.ready():
            return
        try:
            self._queue.put_nowait(str(text)[:3500])
        except queue.Full:
            pass

    def _loop(self):
        last_sent = 0.0
        while not self._stop.is_set():
            try:
                message = self._queue.get(timeout=1.0)
            except queue.Empty:
                continue
            wait = MIN_INTERVAL - (time.monotonic() - last_sent)
            if wait > 0:
                self._stop.wait(wait)
            ok, detail = self.send(message)
            last_sent = time.monotonic()
            if ok:
                self.sent += 1
            else:
                self.failed += 1
                self.last_error = detail

    # -- transport ----------------------------------------------------------
    def send(self, text: str, timeout: int = 10) -> tuple:
        if not self.token or not self.chat_id:
            return False, "Bot token and chat id are both required."
        payload = urllib.parse.urlencode({
            "chat_id": self.chat_id,
            "text": text[:4000],
            "disable_web_page_preview": "true",
        }).encode("utf-8")
        request = urllib.request.Request(
            API.format(token=self.token), data=payload, method="POST"
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                body = response.read(4096).decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            return False, f"Telegram answered {exc.code}"
        except Exception as exc:
            return False, str(exc)
        try:
            data = json.loads(body)
        except Exception:
            return False, "Unexpected answer from Telegram."
        if data.get("ok"):
            return True, "sent"
        return False, str(data.get("description", "Telegram rejected the message."))

    def test(self) -> tuple:
        return self.send("TBD: test alert from " + time.strftime("%Y-%m-%d %H:%M:%S"))
