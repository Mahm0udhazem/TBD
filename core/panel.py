"""Local web panel for a phone on the same network.

Read-only on purpose. It shows state and never changes anything, so a stolen
phone cannot turn a shield off or delete a firewall rule. It is off by
default, it only starts when the user enables it, and every request must carry
the token in its path.

Anyone who has the link can read the panel while it is running. That is
documented rather than hidden.
"""

import json
import hmac
import secrets
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="refresh" content="15">
<title>TBD</title>
<style>
:root{color-scheme:dark}
body{margin:0;background:#0b0e14;color:#e8ecf1;font:15px/1.5 -apple-system,Segoe UI,Roboto,sans-serif}
header{padding:18px 16px;border-bottom:1px solid #222a38;display:flex;justify-content:space-between;align-items:center}
h1{font-size:17px;margin:0;letter-spacing:.02em}
.badge{font-size:12px;padding:4px 10px;border-radius:999px;background:#14351f;color:#5bd67f}
.badge.alert{background:#3a1618;color:#ff8a8a}
main{padding:16px;display:grid;gap:12px}
.card{background:#121722;border:1px solid #1f2733;border-radius:14px;padding:14px}
.card h2{font-size:12px;text-transform:uppercase;letter-spacing:.08em;color:#8a94a6;margin:0 0 10px}
.row{display:flex;justify-content:space-between;padding:6px 0;border-bottom:1px solid #1a212c;font-size:14px}
.row:last-child{border-bottom:0}
.muted{color:#8a94a6}
.ok{color:#5bd67f}.warn{color:#ffc95b}.bad{color:#ff8a8a}
pre{white-space:pre-wrap;word-break:break-word;font-size:12px;color:#9aa4b5;margin:0}
footer{padding:14px 16px;color:#5c6677;font-size:12px}
</style></head><body>
<header><h1>TBD __VERSION__</h1><span class="badge __STATUS_CLASS__">__STATUS__</span></header>
<main>__BODY__</main>
<footer>Read-only panel. Refreshes every 15 seconds.</footer>
</body></html>
"""


def token_matches(path: str, token: str) -> bool:
    """Compare the token in constant time, and only against the two paths the
    panel serves. The panel is read-only, but a timing oracle is free to avoid."""
    for suffix in ("", "/api"):
        expected = f"/{token}{suffix}"
        if hmac.compare_digest(path.encode(), expected.encode()):
            return True
    return False


def client_allowed(address: str) -> bool:
    """The panel answers the machine itself and its own network. Anything
    routable from the internet is refused even if the token leaks."""
    if not address:
        return False
    if address in ("::1", "localhost"):
        return True
    if address.startswith("::ffff:"):
        address = address[7:]
    try:
        from core.intrusion import is_private

        return is_private(address)
    except Exception:
        return address.startswith(("127.", "10.", "192.168."))


class _Handler(BaseHTTPRequestHandler):
    server_version = "TBD"

    def log_message(self, *args):  # keep the console quiet
        pass

    def do_GET(self):
        panel = self.server.panel
        if not client_allowed(self.client_address[0]):
            self._send(404, "text/plain", "Not found.")
            return
        token = panel.token
        path = self.path.split("?")[0].rstrip("/")
        if not token or not token_matches(path, token):
            self._send(404, "text/plain", "Not found.")
            return
        try:
            state = panel.state_provider() if panel.state_provider else {}
        except Exception as exc:
            self._send(500, "text/plain", "The panel could not read host state: "
                       + type(exc).__name__)
            return
        if path.endswith("/api"):
            self._send(200, "application/json", json.dumps(state, indent=2))
            return
        self._send(200, "text/html; charset=utf-8", _render(state))

    def _send(self, code: int, content_type: str, body: str):
        payload = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(payload)


def _render(state: dict) -> str:
    status = state.get("status_text", "Unknown")
    alert = bool(state.get("threats", 0))
    rows = []

    def card(title, pairs):
        body = "".join(
            f'<div class="row"><span class="muted">{key}</span><span>{value}</span></div>'
            for key, value in pairs
        )
        return f'<div class="card"><h2>{title}</h2>{body}</div>'

    rows.append(card("Host", [
        ("Hostname", state.get("hostname", "")),
        ("Uptime", state.get("uptime", "")),
        ("Privileges", state.get("privileges", "")),
    ]))
    rows.append(card("Protection", [
        ("Threats blocked", state.get("threats", 0)),
        ("Canaries", state.get("canaries", 0)),
        ("Quarantined", state.get("quarantine", 0)),
        ("Shields running", state.get("shields_running", "")),
    ]))
    firewall = state.get("firewall", {})
    if firewall:
        rows.append(card("Firewall", [
            ("Backend", firewall.get("backend", "")),
            ("State", "on" if firewall.get("enabled") else "off"),
            ("TBD rules", len(firewall.get("rules", []))),
        ]))
    bans = state.get("bans", [])
    if bans:
        rows.append(card("Banned addresses", [
            (item.get("ip", ""), f"{item.get('count', 0)} failures") for item in bans[:10]
        ]))
    events = state.get("events", [])[:12]
    if events:
        rows.append(
            '<div class="card"><h2>Recent events</h2><pre>'
            + "\n".join(str(item) for item in events)
            + "</pre></div>"
        )
    html = PAGE.replace("__VERSION__", str(state.get("version", "")))
    html = html.replace("__STATUS__", status)
    html = html.replace("__STATUS_CLASS__", "alert" if alert else "")
    return html.replace("__BODY__", "".join(rows))


class Panel:
    def __init__(self, state_provider=None, port: int = 8787, token: str = ""):
        self.state_provider = state_provider
        self.port = int(port or 8787)
        self.token = token or secrets.token_urlsafe(12)
        self._server = None
        self._thread = None

    def running(self) -> bool:
        return self._server is not None

    def start(self) -> tuple:
        if self._server is not None:
            return True, "already running", self.url()
        # Listen on every interface so the phone can reach the machine by any
        # of its addresses, including loopback. client_allowed() turns away
        # anything that is not on a private network, which is the part that
        # keeps this off the public internet even if the port is forwarded.
        try:
            server = ThreadingHTTPServer(("0.0.0.0", self.port), _Handler)
        except OSError as exc:
            return False, f"Port {self.port} is not available: {exc}", ""
        server.panel = self
        server.daemon_threads = True
        self._server = server
        self._thread = threading.Thread(target=server.serve_forever, daemon=True,
                                        name="TBDPanel")
        self._thread.start()
        return True, "listening", self.url()

    def stop(self) -> tuple:
        if self._server is None:
            return True, "already stopped"
        try:
            self._server.shutdown()
            self._server.server_close()
        except Exception:
            pass
        self._server = None
        self._thread = None
        return True, "stopped"

    def url(self) -> str:
        return f"http://{lan_address()}:{self.port}/{self.token}/"

    def rotate_token(self) -> str:
        self.token = secrets.token_urlsafe(12)
        return self.token


def lan_address() -> str:
    """Best-effort LAN address of this host, without sending any packet."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("10.255.255.255", 1))
            return probe.getsockname()[0]
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return "127.0.0.1"
