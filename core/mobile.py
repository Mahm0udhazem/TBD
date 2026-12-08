"""The mobile companion: TBD on a phone, installable, with its own sign-in.

`core.panel` stays what it was: a read-only page for a phone on the same
network, reached with a token in the path, refused for anything routable from
the internet. This module is the app worth installing. It serves an installable
web app (a PWA, so the same code runs on Android and iOS) and a small JSON API
behind device authentication, so the phone can reach the host from home and
through a tunnel from anywhere without turning the host into an open page.

Three rules are enforced here rather than documented and hoped for:

* Nothing outside the private network is served without a paired device. A
  request whose forwarded headers say it came from the internet is refused
  unless remote access was switched on, the request arrived over https, and
  the cookie names a device that was paired on the host itself. A leaked URL
  is not enough to read this host.
* The phone may change exactly two things: block an address, and lift a ban.
  Everything else it sees is read-only, which is what stops a stolen phone
  from switching a shield off. Both actions need the same root the CLI needs,
  and both answer with what actually happened.
* Pairing is a six digit code the host prints, valid for ten minutes, single
  use, and burned after five wrong guesses.

There is no background push. A phone with the app closed is reached by the
Telegram path in `core.telegram`, which already exists; the app notifies while
it is open. Push would need a push service and a subscription store, and this
module will not pretend to have one.
"""

import base64
import hashlib
import hmac
import json
import os
import secrets
import socket
import ssl
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

from core.version import __version__

DEVICE_COOKIE = "tbd_device"
COOKIE_MAX_AGE = 180 * 86400
PAIRING_TTL = 600
PAIRING_ATTEMPTS = 5
BODY_LIMIT = 4096
MAX_DEVICES = 10

ASSET_DIR = Path(__file__).resolve().parent.parent / "assets" / "mobile"

# Served without a device, because a login screen has to load before there is
# a session. None of it carries host state.
STATIC_TYPES = {
    "/": "text/html; charset=utf-8",
    "/index.html": "text/html; charset=utf-8",
    "/app.js": "text/javascript; charset=utf-8",
    "/sw.js": "text/javascript; charset=utf-8",
    "/manifest.webmanifest": "application/manifest+json",
    "/icon-192.png": "image/png",
    "/icon-512.png": "image/png",
    "/apple-touch-icon.png": "image/png",
}

ICON_FILES = {
    "/icon-192.png": "icon-192.png",
    "/icon-512.png": "icon-512.png",
    "/apple-touch-icon.png": "icon-180.png",
}

# A one pixel transparent PNG. Only used when the real icons are missing from
# the tree, so a broken asset shows up as a blank icon instead of a crash.
FALLBACK_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6"
    "kgAAAABJRU5ErkJggg=="
)

CSP = (
    "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
    "script-src 'self'; connect-src 'self'; manifest-src 'self'; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)


# ------------------------------------------------------------------- secrets ---

def hash_secret(secret: str) -> str:
    return hashlib.sha256((secret or "").encode("utf-8")).hexdigest()


def new_device_token() -> str:
    return secrets.token_urlsafe(32)


def _write_private(path: Path, payload: dict):
    """Write JSON so only this user can read it, and never half written."""
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=str(path.parent),
                                         prefix=path.name + ".", suffix=".tmp",
                                         delete=False)
    try:
        json.dump(payload, handle, indent=2)
        handle.flush()
        os.fsync(handle.fileno())
    finally:
        handle.close()
    try:
        os.chmod(handle.name, 0o600)
    except OSError:
        pass
    os.replace(handle.name, path)


def _read_json(path: Path) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as handle:
            data = json.load(handle)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


# ------------------------------------------------------------------- devices ---

class DeviceStore:
    """Paired phones. Only the hash of a token is on disk, so the file is not
    a set of working credentials if it is ever copied."""

    def __init__(self, path):
        self.path = Path(path)
        self._lock = threading.Lock()

    def _load(self) -> list:
        data = _read_json(self.path)
        devices = data.get("devices")
        return devices if isinstance(devices, list) else []

    def _save(self, devices: list):
        _write_private(self.path, {"devices": devices})

    def add(self, label: str = "") -> tuple:
        token = new_device_token()
        record = {
            "id": "dev-" + secrets.token_hex(6),
            "label": (label or "phone").strip()[:40] or "phone",
            "hash": hash_secret(token),
            "created": time.strftime("%Y-%m-%d %H:%M:%S"),
            "last_seen": 0,
        }
        with self._lock:
            devices = self._load()
            devices = [item for item in devices if isinstance(item, dict)][-MAX_DEVICES + 1:]
            devices.append(record)
            self._save(devices)
        return token, {key: record[key] for key in ("id", "label", "created")}

    def list(self) -> list:
        with self._lock:
            devices = [item for item in self._load() if isinstance(item, dict)]
        return [{key: item.get(key) for key in ("id", "label", "created", "last_seen")}
                for item in devices]

    def verify(self, token: str):
        """Return the matching device record, or None. Compared in constant
        time against every stored hash so a wrong token cannot be timed."""
        if not token:
            return None
        digest = hash_secret(token)
        found = None
        with self._lock:
            devices = [item for item in self._load() if isinstance(item, dict)]
            for item in devices:
                if hmac.compare_digest(str(item.get("hash", "")), digest):
                    found = item
                    break
            if found is not None:
                now = int(time.time())
                if now - int(found.get("last_seen") or 0) > 60:
                    found["last_seen"] = now
                    for item in devices:
                        if item.get("id") == found.get("id"):
                            item["last_seen"] = now
                    try:
                        self._save(devices)
                    except Exception:
                        pass
        return dict(found) if found else None

    def revoke(self, device_id: str) -> bool:
        with self._lock:
            devices = [item for item in self._load() if isinstance(item, dict)]
            kept = [item for item in devices if item.get("id") != device_id]
            if len(kept) == len(devices):
                return False
            self._save(kept)
        return True

    def count(self) -> int:
        return len(self.list())


# ------------------------------------------------------------------- pairing ---

class PairingStore:
    """One live pairing code at a time, on disk so `tbd mobile pair` in one
    process can be redeemed by the server in another."""

    def __init__(self, path, ttl: int = PAIRING_TTL, attempts: int = PAIRING_ATTEMPTS):
        self.path = Path(path)
        self.ttl = int(ttl)
        self.attempts = int(attempts)
        self._lock = threading.Lock()

    def create(self) -> str:
        code = "".join(secrets.choice("0123456789") for _ in range(6))
        with self._lock:
            _write_private(self.path, {
                "hash": hash_secret(code),
                "expires": time.time() + self.ttl,
                "attempts": self.attempts,
            })
        return code

    def pending(self) -> bool:
        data = _read_json(self.path)
        return bool(data) and float(data.get("expires") or 0) > time.time()

    def consume(self, code: str) -> bool:
        """Redeem the code once. A wrong guess spends one attempt; running out
        or expiring deletes the code, so a code cannot be brute forced."""
        code = (code or "").strip()
        with self._lock:
            data = _read_json(self.path)
            if not data:
                return False
            if float(data.get("expires") or 0) <= time.time():
                self._clear()
                return False
            if not code.isdigit() or len(code) != 6:
                data["attempts"] = int(data.get("attempts") or 0) - 1
                if data["attempts"] <= 0:
                    self._clear()
                else:
                    _write_private(self.path, data)
                return False
            if hmac.compare_digest(str(data.get("hash", "")), hash_secret(code)):
                self._clear()
                return True
            data["attempts"] = int(data.get("attempts") or 0) - 1
            if data["attempts"] <= 0:
                self._clear()
            else:
                _write_private(self.path, data)
            return False

    def clear(self):
        with self._lock:
            self._clear()

    def _clear(self):
        try:
            self.path.unlink()
        except FileNotFoundError:
            pass
        except OSError:
            pass


# -------------------------------------------------------------- rate limiting ---

class AttemptLimiter:
    """Counts failures per client address in a sliding window. A phone on the
    wrong wifi is not the threat; a script guessing pairing codes is."""

    def __init__(self, limit: int = 8, window_seconds: int = 600):
        self.limit = int(limit)
        self.window = int(window_seconds)
        self._hits = {}
        self._lock = threading.Lock()

    def _recent(self, key: str) -> list:
        now = time.time()
        return [stamp for stamp in self._hits.get(key, []) if now - stamp < self.window]

    def blocked(self, key: str) -> bool:
        with self._lock:
            return len(self._recent(key)) >= self.limit

    def fail(self, key: str):
        with self._lock:
            hits = self._recent(key)
            hits.append(time.time())
            self._hits[key] = hits

    def reset(self, key: str):
        with self._lock:
            self._hits.pop(key, None)


# ----------------------------------------------------------------- exposure ---

def forwarded_headers(headers) -> bool:
    for name in ("CF-Connecting-IP", "X-Forwarded-For", "X-Real-IP", "True-Client-IP"):
        if headers.get(name):
            return True
    return False


def request_is_https(headers) -> bool:
    proto = (headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
    if proto:
        return proto == "https"
    visitor = (headers.get("CF-Visitor") or "").replace(" ", "")
    return '"scheme":"https"' in visitor


def _is_local(address: str) -> bool:
    if not address:
        return False
    if address.startswith("::ffff:"):
        address = address[7:]
    if address in ("::1", "localhost"):
        return True
    try:
        from core.intrusion import is_private

        return is_private(address)
    except Exception:
        return address.startswith(("127.", "10.", "192.168."))


def classify_client(address: str, headers, remote_enabled: bool) -> tuple:
    """Decide whether this request may be answered at all.

    Returns (kind, reason) where kind is "local", "remote" or "denied".
    "remote" means: reached us through a tunnel, and every remote rule holds.
    """
    if not _is_local(address):
        return "denied", "This host answers its own network only."
    if not forwarded_headers(headers):
        return "local", ""
    if not remote_enabled:
        return "denied", ("Remote access is off. Run `tbd mobile start --remote` "
                          "after reading docs/MOBILE.md.")
    if not request_is_https(headers):
        return "denied", "A tunnel request must arrive over https."
    return "remote", ""


# ------------------------------------------------------------------ actions ---

class Actions:
    """The only two changes the phone may make, and nothing else."""

    def __init__(self, firewall=None, guard=None):
        self.firewall = firewall
        self.guard = guard

    def capabilities(self) -> dict:
        try:
            caps = self.firewall.capabilities() if self.firewall is not None else {}
        except Exception:
            caps = {}
        return {
            "block": bool(caps.get("available")),
            "lift_ban": self.guard is not None,
            "firewall": caps.get("backend", "") or "",
            "detail": caps.get("detail", "") or "",
        }

    def block(self, address: str) -> tuple:
        from core.firewall import valid_address

        address = (address or "").strip()
        if self.firewall is None:
            return False, "No firewall on this host."
        if not valid_address(address):
            return False, "That is not an IP address or a CIDR block."
        ok, message, _commands = self.firewall.add_rule(
            action="block", direction="in", address=address, label="mobile")
        return ok, message

    def lift_ban(self, address: str) -> tuple:
        from core.firewall import valid_address

        address = (address or "").strip()
        if self.guard is None:
            return False, "The brute-force guard is not running on this host."
        if not valid_address(address):
            return False, "That is not an IP address."
        ok, message = self.guard.unban(address)
        return bool(ok), message


# ---------------------------------------------------------------------- app ---

class MobileApp:
    def __init__(self, state_provider=None, port: int = 8788, host: str = "0.0.0.0",
                 settings=None, actions=None, devices_path=None, pairing_path=None,
                 remote_enabled: bool = False, tls_cert: str = "", tls_key: str = ""):
        self.state_provider = state_provider
        self.requested_port = int(port or 8788)
        self.host = host
        self.settings = settings or {}
        self.actions = actions if actions is not None else Actions()
        root = self._config_root()
        self.devices = DeviceStore(devices_path or (root / "mobile_devices.json"))
        self.pairing = PairingStore(pairing_path or (root / "mobile_pairing.json"))
        self.limiter = AttemptLimiter()
        self.remote_enabled = bool(remote_enabled)
        self.tls_cert = str(tls_cert or "")
        self.tls_key = str(tls_key or "")
        self._server = None
        self._thread = None
        self.port = self.requested_port

    @staticmethod
    def _config_root() -> Path:
        try:
            from core.settings_manager import SettingsManager

            return Path(SettingsManager.CONFIG_DIR)
        except Exception:
            return Path.home() / ".config" / "TBD"

    # -- lifecycle ----------------------------------------------------------
    def running(self) -> bool:
        return self._server is not None

    def start(self) -> tuple:
        if self._server is not None:
            return True, "already running", self.url()
        context = self._tls_context()
        if context is False:
            return False, "TLS is configured but the certificate or key is missing.", ""
        try:
            server = ThreadingHTTPServer((self.host, self.requested_port), _Handler)
        except OSError as exc:
            return False, f"Port {self.requested_port} is not available: {exc}", ""
        server.daemon_threads = True
        server.app = self
        if context:
            try:
                server.socket = context.wrap_socket(server.socket, server_side=True)
            except Exception as exc:
                server.server_close()
                return False, f"Could not start TLS: {exc}", ""
        self._server = server
        self.port = server.server_address[1]
        self._thread = threading.Thread(target=server.serve_forever, daemon=True,
                                        name="TBDMobile")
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

    def _tls_context(self):
        if not (self.tls_cert or self.tls_key):
            return None
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(self.tls_cert, self.tls_key or None)
            return context
        except Exception:
            return False

    def scheme(self) -> str:
        return "https" if (self.tls_cert and self.tls_key) else "http"

    def url(self) -> str:
        return f"{self.scheme()}://{lan_address()}:{self.port}/"

    # -- pairing ------------------------------------------------------------
    def create_pairing_code(self) -> str:
        return self.pairing.create()

    def pair(self, code: str, label: str = "") -> tuple:
        if not self.pairing.consume(code):
            return False, "That code is wrong or has expired. Run `tbd mobile pair` again.", None
        token, record = self.devices.add(label)
        return True, "paired", {"token": token, "device": record}

    # -- requests -----------------------------------------------------------
    def classify(self, address: str, headers) -> tuple:
        return classify_client(address, headers, self.remote_enabled)

    def authenticate(self, headers):
        cookie = _cookie(headers.get("Cookie") or "", DEVICE_COOKIE)
        return self.devices.verify(cookie)

    def same_origin(self, headers) -> bool:
        """A browser sends Origin on a cross-site POST. If it names another
        host, the request did not come from the app we served."""
        origin = headers.get("Origin")
        if not origin:
            return True
        host = (headers.get("Host") or "").lower()
        try:
            parts = urlsplit(origin)
        except Exception:
            return False
        return bool(parts.netloc) and parts.netloc.lower() == host

    def payload(self, record: dict, kind: str) -> dict:
        try:
            state = self.state_provider() if self.state_provider else {}
        except Exception as exc:
            state = {"error": "host state could not be read: " + type(exc).__name__}
        return {
            "app": "tbd",
            "version": __version__,
            "mode": kind,
            "device": {"id": record.get("id", ""), "label": record.get("label", "")},
            "actions": self.actions.capabilities(),
            "state": state,
        }


def _cookie(header: str, name: str) -> str:
    for part in (header or "").split(";"):
        key, _, value = part.strip().partition("=")
        if key == name:
            return value
    return ""


def asset_bytes(path: str) -> bytes:
    name = ICON_FILES.get(path)
    if name:
        try:
            return (ASSET_DIR / name).read_bytes()
        except OSError:
            return FALLBACK_PNG
    if path == "/manifest.webmanifest":
        return manifest_json().encode("utf-8")
    if path == "/app.js":
        return APP_JS.encode("utf-8")
    if path == "/sw.js":
        return SW_JS.replace("__VERSION__", __version__).encode("utf-8")
    return APP_HTML.replace("__VERSION__", __version__).encode("utf-8")


def manifest_json() -> str:
    return json.dumps({
        "name": "TBD",
        "short_name": "TBD",
        "description": "The TBD shield on this host, on your phone.",
        "start_url": "/",
        "scope": "/",
        "display": "standalone",
        "orientation": "portrait",
        "background_color": "#0b0e14",
        "theme_color": "#0b0e14",
        "icons": [
            {"src": "/icon-192.png", "sizes": "192x192", "type": "image/png", "purpose": "any"},
            {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "any"},
            {"src": "/icon-512.png", "sizes": "512x512", "type": "image/png", "purpose": "maskable"},
        ],
    }, indent=2)


class _Handler(BaseHTTPRequestHandler):
    server_version = "TBD"
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # a phone polling every 5s must not fill a log
        pass

    # -- plumbing -----------------------------------------------------------
    def _common(self, content_type: str, length: int, code: int = 200):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(length))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cross-Origin-Opener-Policy", "same-origin")
        self.send_header("Permissions-Policy", "geolocation=(), camera=(), microphone=()")
        self.send_header("Content-Security-Policy", CSP)
        if self.server.app.scheme() == "https" or request_is_https(self.headers):
            self.send_header("Strict-Transport-Security", "max-age=86400")

    def _send(self, code: int, content_type: str, body: bytes, cookie: str = ""):
        self._common(content_type, len(body), code)
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        try:
            self.wfile.write(body)
        except Exception:
            pass

    def _json(self, code: int, payload: dict, cookie: str = ""):
        self._send(code, "application/json", json.dumps(payload).encode("utf-8"), cookie)

    def _not_found(self):
        self._send(404, "text/plain; charset=utf-8", b"Not found.")

    def _body(self) -> dict:
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > BODY_LIMIT:
            return {}
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
        except Exception:
            return {}
        return data if isinstance(data, dict) else {}

    def _allowed(self):
        app = self.server.app
        kind, reason = app.classify(self.client_address[0], self.headers)
        return kind, reason

    # -- routes -------------------------------------------------------------
    def do_GET(self):
        app = self.server.app
        kind, _reason = self._allowed()
        if kind == "denied":
            self._not_found()
            return
        path = urlsplit(self.path).path
        if path == "/api/state":
            record = app.authenticate(self.headers)
            if record is None:
                self._json(401, {"error": "unpaired",
                                 "detail": "Pair this phone from the host with `tbd mobile pair`."})
                return
            self._json(200, app.payload(record, kind))
            return
        if path in STATIC_TYPES:
            self._send(200, STATIC_TYPES[path], asset_bytes(path))
            return
        self._not_found()

    def do_POST(self):
        app = self.server.app
        kind, _reason = self._allowed()
        if kind == "denied":
            self._not_found()
            return
        # A cross-site form cannot set a header and cannot survive the origin
        # check, so neither can be used to spend a pairing attempt or a ban.
        if self.headers.get("X-TBD-Client") != "mobile" or not app.same_origin(self.headers):
            self._json(403, {"error": "refused",
                             "detail": "This request did not come from the TBD app."})
            return
        path = urlsplit(self.path).path
        client = self.client_address[0]

        if path == "/api/pair":
            if app.limiter.blocked(client):
                self._json(429, {"error": "too many attempts",
                                 "detail": "Wait a few minutes, then run `tbd mobile pair` again."})
                return
            body = self._body()
            ok, message, result = app.pair(body.get("code", ""), body.get("label", ""))
            if not ok:
                app.limiter.fail(client)
                self._json(401, {"error": "not paired", "detail": message})
                return
            app.limiter.reset(client)
            secure = "; Secure" if (app.scheme() == "https" or request_is_https(self.headers)) else ""
            cookie = (f"{DEVICE_COOKIE}={result['token']}; Path=/; HttpOnly; "
                      f"SameSite=Strict; Max-Age={COOKIE_MAX_AGE}{secure}")
            self._json(200, {"paired": True, "device": result["device"]}, cookie=cookie)
            return

        record = app.authenticate(self.headers)
        if record is None:
            self._json(401, {"error": "unpaired"})
            return

        if path in ("/api/block", "/api/unban"):
            body = self._body()
            address = body.get("address", "")
            if path == "/api/block":
                caps = app.actions.capabilities()
                if not caps.get("block"):
                    self._json(409, {"error": "unsupported",
                                     "detail": caps.get("detail") or
                                     "This host has no firewall backend TBD can control."})
                    return
                ok, message = app.actions.block(address)
            else:
                ok, message = app.actions.lift_ban(address)
            self._json(200 if ok else 400, {"ok": bool(ok), "message": message,
                                            "address": address})
            return

        if path == "/api/logout":
            app.devices.revoke(record.get("id", ""))
            expired = f"{DEVICE_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
            self._json(200, {"ok": True}, cookie=expired)
            return

        self._not_found()


def lan_address() -> str:
    """Best effort local address, without sending a packet anywhere."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            probe.connect(("10.255.255.255", 1))
            return probe.getsockname()[0]
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return "127.0.0.1"


APP_HTML = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="theme-color" content="#0b0e14">
<meta name="color-scheme" content="dark">
<title>TBD</title>
<link rel="manifest" href="/manifest.webmanifest">
<link rel="icon" href="/icon-192.png" sizes="192x192">
<link rel="apple-touch-icon" href="/apple-touch-icon.png">
<meta name="apple-mobile-web-app-capable" content="yes">
<meta name="mobile-web-app-capable" content="yes">
<meta name="apple-mobile-web-app-title" content="TBD">
<meta name="apple-mobile-web-app-status-bar-style" content="black-translucent">
<style>
:root{color-scheme:dark;--bg:#0b0e14;--card:#121722;--line:#1f2733;--text:#e8ecf1;
--muted:#8a94a6;--ok:#5bd67f;--warn:#ffc95b;--bad:#ff8a8a;--accent:#4dabf7}
*{box-sizing:border-box}
html,body{margin:0;background:var(--bg);color:var(--text);
font:16px/1.45 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;
-webkit-text-size-adjust:100%}
body{padding:env(safe-area-inset-top) env(safe-area-inset-right)
env(safe-area-inset-bottom) env(safe-area-inset-left)}
header{position:sticky;top:0;z-index:5;display:flex;align-items:center;gap:10px;
padding:14px 16px;background:rgba(11,14,20,.94);backdrop-filter:blur(8px);
border-bottom:1px solid var(--line)}
header h1{font-size:17px;margin:0;letter-spacing:.02em;flex:1}
.badge{font-size:12px;padding:5px 11px;border-radius:999px;background:#14351f;color:var(--ok)}
.badge.alert{background:#3a1618;color:var(--bad)}
.badge.paused{background:#3a2f14;color:var(--warn)}
main{padding:14px;display:grid;gap:12px;max-width:680px;margin:0 auto}
.card{background:var(--card);border:1px solid var(--line);border-radius:16px;padding:14px}
.card h2{font-size:11px;text-transform:uppercase;letter-spacing:.09em;color:var(--muted);
margin:0 0 10px}
.row{display:flex;justify-content:space-between;gap:12px;padding:7px 0;
border-bottom:1px solid #1a212c;font-size:15px}
.row:last-child{border-bottom:0}
.row .k{color:var(--muted)}
.mono{font-variant-numeric:tabular-nums}
.ok{color:var(--ok)}.warn{color:var(--warn)}.bad{color:var(--bad)}
button{font:inherit;border-radius:12px;border:1px solid var(--line);background:#1a2231;
color:var(--text);padding:11px 14px;min-height:44px;cursor:pointer}
button:active{background:#243044}
button.primary{background:#1d4ed8;border-color:#1d4ed8}
button.danger{background:#3a1618;border-color:#5b2326;color:#ffb4b4}
button:disabled{opacity:.5}
.actions{display:flex;flex-wrap:wrap;gap:10px;margin-top:12px}
input[type=text]{font:inherit;flex:1;min-width:0;padding:11px 12px;border-radius:12px;
border:1px solid var(--line);background:#0d1219;color:var(--text);min-height:44px}
pre{white-space:pre-wrap;word-break:break-word;font-size:12.5px;color:#9aa4b5;margin:0;
font-family:ui-monospace,SFMono-Regular,Menlo,monospace}
.hint{color:var(--muted);font-size:13px;margin:8px 0 0}
footer{padding:18px 16px 28px;color:#5c6677;font-size:12px;text-align:center}
#pairing{display:none}
#pairing.on{display:block}
#pairing input{width:100%;text-align:center;letter-spacing:.4em;font-size:22px}
#app.off{display:none}
.bans{display:grid;gap:8px}
.ban{display:flex;align-items:center;gap:10px;justify-content:space-between;
padding:8px 0;border-bottom:1px solid #1a212c}
.ban:last-child{border-bottom:0}
.ban .who{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:14px}
.ban .meta{color:var(--muted);font-size:12px}
.msg{margin-top:10px;font-size:13px}
</style>
</head>
<body>
<header>
  <h1>TBD <span id="ver" class="mono"></span></h1>
  <span id="status" class="badge">Connecting</span>
</header>
<main>
  <section id="pairing" class="card">
    <h2>Pair this phone</h2>
    <p class="hint">On the host, run <b>tbd mobile pair</b> and type the six digits it prints.
    The code works once and expires in ten minutes.</p>
    <form id="pairform" autocomplete="off">
      <input id="code" type="text" inputmode="numeric" pattern="[0-9]*" maxlength="6"
             placeholder="000000" aria-label="Pairing code" required>
      <div class="actions">
        <button class="primary" type="submit">Pair</button>
      </div>
    </form>
    <p id="pairmsg" class="msg"></p>
  </section>

  <div id="app" class="off">
    <section class="card">
      <h2>Protection</h2>
      <div id="protection"></div>
    </section>
    <section class="card">
      <h2>Firewall</h2>
      <div id="firewall"></div>
    </section>
    <section class="card" id="bancard" hidden>
      <h2>Banned addresses</h2>
      <div id="bans" class="bans"></div>
    </section>
    <section class="card">
      <h2>Recent events</h2>
      <pre id="events">Nothing reported yet.</pre>
    </section>
    <section class="card">
      <h2>Block an address</h2>
      <div class="actions">
        <input id="address" type="text" inputmode="decimal" placeholder="203.0.113.9"
               aria-label="Address to block">
        <button id="blockbtn" class="danger" type="button">Block</button>
      </div>
      <p id="actionmsg" class="msg"></p>
      <p class="hint" id="actionhint"></p>
    </section>
    <section class="card">
      <h2>Alerts</h2>
      <div class="actions">
        <button id="notifybtn" type="button">Turn on notifications</button>
        <button id="logoutbtn" type="button">Unpair this phone</button>
      </div>
      <p class="hint" id="notifyhint">Alerts show while this app is open. For a closed
      phone, use the Telegram alerts TBD already sends.</p>
    </section>
  </div>
</main>
<footer id="foot">Read-only except blocking and lifting a ban.</footer>
<script src="/app.js" defer></script>
</body>
</html>
"""

APP_JS = """(function () {
  'use strict';
  var timer = null;
  var lastAlert = window.localStorage.getItem('tbd.lastAlert') || '';
  var pairing = document.getElementById('pairing');
  var appBox = document.getElementById('app');

  function text(node, value) {
    node.textContent = value === undefined || value === null ? '' : String(value);
  }

  function row(key, value, cls) {
    var div = document.createElement('div');
    div.className = 'row';
    var k = document.createElement('span');
    k.className = 'k';
    text(k, key);
    var v = document.createElement('span');
    if (cls) { v.className = cls; }
    text(v, value);
    div.appendChild(k);
    div.appendChild(v);
    return div;
  }

  function fill(target, rows) {
    target.innerHTML = '';
    rows.forEach(function (item) { target.appendChild(item); });
  }

  function setStatus(payload) {
    var badge = document.getElementById('status');
    var state = payload.state || {};
    var label = state.status_text || 'Unknown';
    badge.className = 'badge';
    if (Number(state.threats || 0) > 0) { badge.className = 'badge alert'; }
    else if (label === 'Protection paused') { badge.className = 'badge paused'; }
    text(badge, label);
  }

  function renderBans(payload) {
    var card = document.getElementById('bancard');
    var box = document.getElementById('bans');
    var bans = (payload.state || {}).bans || [];
    box.innerHTML = '';
    if (!bans.length) { card.hidden = true; return; }
    card.hidden = false;
    bans.forEach(function (ban) {
      var line = document.createElement('div');
      line.className = 'ban';
      var left = document.createElement('div');
      var who = document.createElement('div');
      who.className = 'who';
      text(who, ban.ip);
      var meta = document.createElement('div');
      meta.className = 'meta';
      text(meta, ban.count + ' failures, ' + Math.round((ban.remaining || 0) / 60) + ' min left');
      left.appendChild(who);
      left.appendChild(meta);
      line.appendChild(left);
      if (payload.actions && payload.actions.lift_ban) {
        var button = document.createElement('button');
        button.type = 'button';
        text(button, 'Lift');
        button.addEventListener('click', function () { act('/api/unban', ban.ip, button); });
        line.appendChild(button);
      }
      box.appendChild(line);
    });
  }

  function render(payload) {
    var state = payload.state || {};
    document.getElementById('ver').textContent = 'v' + (payload.version || '');
    setStatus(payload);
    fill(document.getElementById('protection'), [
      row('Threats blocked', state.threats || 0),
      row('Canaries', state.canaries || 0),
      row('Quarantined', state.quarantine || 0),
      row('Shields running', state.shields_running || '0/0'),
      row('Host', state.hostname || ''),
      row('Uptime', state.uptime || ''),
      row('Privileges', state.privileges || '')
    ]);
    var firewall = state.firewall || {};
    fill(document.getElementById('firewall'), [
      row('Backend', firewall.backend || 'none'),
      row('State', firewall.enabled ? 'on' : 'off', firewall.enabled ? 'ok' : 'warn'),
      row('TBD rules', (firewall.rules || []).length),
      row('Mode', payload.mode === 'remote' ? 'remote, over https' : 'on your network')
    ]);
    var events = state.events || [];
    text(document.getElementById('events'),
         events.length ? events.join('\\n') : 'Nothing reported yet.');
    renderBans(payload);
    var caps = payload.actions || {};
    document.getElementById('blockbtn').disabled = !caps.block;
    text(document.getElementById('actionhint'), caps.block
      ? 'Adds a TBD firewall rule that blocks this address inbound.'
      : (caps.detail || 'This host has no firewall backend TBD can control.'));
    maybeNotify(events, state);
  }

  function maybeNotify(events, state) {
    if (!events.length) { return; }
    // Compare the newest line, not how many lines there are: the host keeps
    // fifteen, so a count stops changing the moment the list is full.
    var newest = String(events[0]);
    if (newest === lastAlert) { return; }
    lastAlert = newest;
    window.localStorage.setItem('tbd.lastAlert', newest);
    if (window.Notification && window.Notification.permission === 'granted' && document.hidden) {
      try {
        new window.Notification('TBD: ' + (state.status_text || 'alert'), {
          body: newest, icon: '/icon-192.png', tag: 'tbd-alert'
        });
      } catch (error) { /* a phone that refuses notifications is not an error */ }
    }
  }

  function showPairing(message) {
    pairing.classList.add('on');
    appBox.classList.add('off');
    text(document.getElementById('pairmsg'), message || '');
    var badge = document.getElementById('status');
    badge.className = 'badge paused';
    text(badge, 'Not paired');
  }

  function showApp() {
    pairing.classList.remove('on');
    appBox.classList.remove('off');
  }

  function saveState(payload) {
    try {
      window.localStorage.setItem('tbd.lastState',
        JSON.stringify({at: Date.now(), payload: payload}));
    } catch (error) { /* private mode: nothing to cache, nothing to break */ }
  }

  function cachedState() {
    try {
      var raw = window.localStorage.getItem('tbd.lastState');
      var parsed = raw ? JSON.parse(raw) : null;
      if (parsed && parsed.payload && parsed.payload.state) { return parsed; }
    } catch (error) { /* a corrupt cache is the same as no cache */ }
    return null;
  }

  function showOffline(at) {
    var badge = document.getElementById('status');
    badge.className = 'badge paused';
    text(badge, 'Offline');
    document.getElementById('blockbtn').disabled = true;
    text(document.getElementById('actionhint'),
         'Blocking needs the host. This screen is the last update it sent.');
    if (at) {
      var when = new Date(at);
      document.getElementById('foot').textContent =
        'Offline. Showing the last update from ' + when.toLocaleTimeString() + '.';
    }
  }

  function load() {
    window.fetch('/api/state', {headers: {'Accept': 'application/json'}, cache: 'no-store'})
      .then(function (response) {
        if (response.status === 401) { showPairing(''); return null; }
        if (!response.ok) { throw new Error('HTTP ' + response.status); }
        return response.json();
      })
      .then(function (payload) {
        if (!payload) { return; }
        showApp();
        render(payload);
        saveState(payload);
      })
      .catch(function () {
        var cached = cachedState();
        if (cached) {
          showApp();
          render(cached.payload);
          showOffline(cached.at);
          return;
        }
        showOffline(0);
      });
  }

  function act(path, address, button) {
    var message = document.getElementById('actionmsg');
    if (button) { button.disabled = true; }
    window.fetch(path, {
      method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-TBD-Client': 'mobile'},
      body: JSON.stringify({address: address})
    }).then(function (response) {
      return response.json().then(function (data) { return {ok: response.ok, data: data}; });
    }).then(function (result) {
      text(message, result.data.message || (result.ok ? 'Done.' : 'Refused.'));
      message.className = 'msg ' + (result.ok ? 'ok' : 'bad');
      load();
    }).catch(function () {
      text(message, 'The host did not answer.');
      message.className = 'msg bad';
    }).then(function () { if (button) { button.disabled = false; } });
  }

  document.getElementById('pairform').addEventListener('submit', function (event) {
    event.preventDefault();
    var code = document.getElementById('code').value.trim();
    var message = document.getElementById('pairmsg');
    window.fetch('/api/pair', {
      method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-TBD-Client': 'mobile'},
      body: JSON.stringify({code: code, label: navigator.platform || 'phone'})
    }).then(function (response) {
      return response.json().then(function (data) { return {ok: response.ok, data: data}; });
    }).then(function (result) {
      if (result.ok) {
        text(message, 'Paired.');
        message.className = 'msg ok';
        load();
      } else {
        text(message, result.data.detail || 'That code did not work.');
        message.className = 'msg bad';
      }
    });
  });

  document.getElementById('blockbtn').addEventListener('click', function () {
    var address = document.getElementById('address').value.trim();
    if (!address) { return; }
    act('/api/block', address, this);
  });

  document.getElementById('logoutbtn').addEventListener('click', function () {
    window.fetch('/api/logout', {
      method: 'POST',
      headers: {'Content-Type': 'application/json', 'X-TBD-Client': 'mobile'},
      body: '{}'
    }).then(function () { showPairing('This phone was unpaired. Pair it again to use it.'); });
  });

  document.getElementById('notifybtn').addEventListener('click', function () {
    var hint = document.getElementById('notifyhint');
    if (!window.Notification) {
      text(hint, 'This browser has no notification support.');
      return;
    }
    window.Notification.requestPermission().then(function (result) {
      text(hint, result === 'granted'
        ? 'Notifications are on while the app is open.'
        : 'Notifications stay off. Telegram still reaches you.');
    });
  });

  if ('serviceWorker' in navigator && window.isSecureContext) {
    window.addEventListener('load', function () {
      navigator.serviceWorker.register('/sw.js').catch(function () { /* http: not installable */ });
    });
  } else if (!window.isSecureContext) {
    document.getElementById('foot').textContent =
      'Installable over https only. On plain http this page works, the app does not install.';
  }

  load();
  timer = window.setInterval(load, 5000);
  document.addEventListener('visibilitychange', function () {
    if (!document.hidden) { load(); }
  });
})();
"""

SW_JS = """/* TBD mobile companion service worker. Caches the shell so the app opens
   without a network, and never caches an answer from /api/. */
const CACHE = 'tbd-__VERSION__';
const SHELL = ['/', '/app.js', '/manifest.webmanifest', '/icon-192.png',
               '/icon-512.png', '/apple-touch-icon.png'];

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(CACHE)
    .then((cache) => cache.addAll(SHELL))
    .then(() => self.skipWaiting()));
});

self.addEventListener('activate', (event) => {
  event.waitUntil(caches.keys()
    .then((keys) => Promise.all(keys.filter((key) => key !== CACHE)
      .map((key) => caches.delete(key))))
    .then(() => self.clients.claim()));
});

self.addEventListener('fetch', (event) => {
  const request = event.request;
  if (request.method !== 'GET') { return; }
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) { return; }
  if (url.pathname.startsWith('/api/')) { return; }
  event.respondWith(
    caches.match(request).then((hit) => hit || fetch(request).then((response) => {
      if (response && response.ok) {
        const copy = response.clone();
        caches.open(CACHE).then((cache) => cache.put(request, copy));
      }
      return response;
    }).catch(() => caches.match('/')))
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  event.waitUntil(self.clients.matchAll({type: 'window'}).then((list) => {
    if (list.length) { return list[0].focus(); }
    return self.clients.openWindow('/');
  }));
});
"""
