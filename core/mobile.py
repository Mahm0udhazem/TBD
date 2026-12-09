"""The mobile companion: TBD on a phone, installable, with its own sign-in.

`core.panel` stays what it was: a read-only page for a phone on the same
network, reached with a token in the path, refused for anything routable from
the internet. This module is the app worth installing. It serves an installable
web app (a PWA, so the same code runs on Android and iOS) and a JSON API behind
device authentication, so the phone can reach the host from home and through a
tunnel from anywhere without turning the host into an open page.

It has the same reach as the desktop window: every screen, and every action the
CLI can take on the host, with the host's own privilege check deciding whether
an action works. `core.mobile_actions` owns that reach; this module owns who is
allowed to ask.

Three rules are enforced here rather than documented and hoped for:

* Nothing outside the private network is served without a paired device. A
  request whose forwarded headers say it came from the internet is refused
  unless remote access was switched on, the request arrived over https, and
  the cookie names a device that was paired on the host itself. A leaked URL
  is not enough to read this host.
* The socket listens on every interface, because a phone on the LAN has to
  reach it, so the private-address check and the device token are what stand
  between this port and the network. Both are enforced here, and every refused
  attempt is written to the host log so a scan is visible rather than silent.
* Pairing is a six digit code the host prints, valid for ten minutes, single
  use, and burned after five wrong guesses.

There is no background push. A phone with the app closed is reached by the
Telegram path in `core.telegram`, which already exists; the app notifies while
it is open.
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

from core.mobile_actions import HostActions
from core.mobile_ui import APP_HTML, APP_JS, SW_JS
from core.version import __version__

# The name this module used when it only had block and unban. Kept so an older
# import keeps working; HostActions has those two methods and everything else.
Actions = HostActions

DEVICE_COOKIE = "tbd_device"
COOKIE_MAX_AGE = 180 * 86400
PAIRING_TTL = 600
PAIRING_ATTEMPTS = 5
BODY_LIMIT = 8192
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

# Reads answer with the object the phone asked for. Every one of them needs a
# paired device; the mapping is here so a new screen has one obvious place to
# register.
READ_ROUTES = {
    "/api/network": "network",
    "/api/quarantine": "quarantine",
    "/api/processes": "processes",
    "/api/feeds": "feeds_status",
    "/api/update": "update",
    "/api/canary": "canary",
    "/api/shields": "shields",
    "/api/vpn": "vpn",
    "/api/settings": "settings_view",
    "/api/devices": "devices",
    "/api/log": "log",
    "/api/doctor": "doctor",
    "/api/unit": "service_unit",
}

# A route that needs a capability the host does not have answers 409 with the
# reason, instead of failing somewhere deeper with a confusing message.
CAPABILITY_GATES = {
    "/api/block": "block",
    "/api/firewall/rule": "rules",
    "/api/firewall/delete": "rules",
    "/api/firewall/enabled": "rules",
    "/api/program/block": "programs",
    "/api/program/unblock": "programs",
    "/api/vpn/up": "vpn",
    "/api/vpn/down": "vpn",
    "/api/vpn/killswitch": "vpn_killswitch",
    "/api/vpn/switch": "vpn",
    "/api/vpn/ip": "vpn",
}

# Writes: path -> (method on HostActions, how to read the arguments out of the
# request body). Every write goes through the same CSRF and Origin check.
MUTATIONS = {
    "/api/block": ("block", lambda body: (body.get("address", ""),)),
    "/api/unban": ("lift_ban", lambda body: (body.get("address", ""),)),
    "/api/firewall/rule": ("firewall_add", lambda body: (body,)),
    "/api/firewall/delete": ("firewall_delete", lambda body: (body.get("id", ""),)),
    "/api/firewall/enabled": ("firewall_set_enabled", lambda body: (body.get("enabled"),)),
    "/api/program/block": ("program_block", lambda body: (body.get("path", ""),)),
    "/api/program/unblock": ("program_unblock", lambda body: (body.get("path", ""),)),
    "/api/process/kill": ("kill_process", lambda body: (body.get("pid"),)),
    "/api/shield": ("shield_set", lambda body: (body.get("name", ""), body.get("enabled"))),
    "/api/quarantine/restore": ("quarantine_restore", lambda body: (body.get("id", ""),)),
    "/api/quarantine/delete": ("quarantine_delete", lambda body: (body.get("id", ""),)),
    "/api/quarantine/scanned": ("quarantine_scanned", lambda body: ()),
    "/api/canary/plant": ("canary_plant", lambda body: ()),
    "/api/canary/clean": ("canary_clean", lambda body: ()),
    "/api/isolate": ("isolate", lambda body: ()),
    "/api/network/restore": ("restore_network", lambda body: ()),
    "/api/vpn/up": ("vpn_up", lambda body: (body.get("name", ""),)),
    "/api/vpn/down": ("vpn_down", lambda body: (body.get("name", ""),)),
    "/api/vpn/killswitch": ("vpn_killswitch", lambda body: (bool(body.get("on")),)),
    "/api/vpn/switch": ("vpn_switch", lambda body: (str(body.get("name") or ""),
                                                    str(body.get("to") or ""))),
    "/api/vpn/ip": ("vpn_ip", lambda body: ()),
    "/api/devices/revoke": ("revoke_device", lambda body: (body.get("id", ""),)),
    "/api/settings": ("update_settings", lambda body: (body.get("settings") or {},)),
    "/api/telegram/test": ("telegram_test", lambda body: ()),
    "/api/scan": ("start_scan", lambda body: (body.get("path", ""), bool(body.get("quick")))),
    "/api/feed/sync": ("start_feed_sync", lambda body: ()),
    "/api/update/check": ("start_update_check",
                          lambda body: (body.get("path", ""), body.get("url", ""))),
    "/api/update/apply": ("start_update_apply",
                          lambda body: (body.get("path", ""), body.get("url", ""),
                                        bool(body.get("force")))),
    "/api/update/rollback": ("start_update_rollback", lambda body: ()),
    "/api/bench": ("start_bench", lambda body: ()),
}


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


# ---------------------------------------------------------------------- app ---

class MobileApp:
    def __init__(self, state_provider=None, port: int = 8788, host: str = "0.0.0.0",
                 settings=None, actions=None, devices_path=None, pairing_path=None,
                 remote_enabled: bool = False, tls_cert: str = "", tls_key: str = "",
                 on_event=None):
        self.state_provider = state_provider
        self.requested_port = int(port or 8788)
        self.host = host
        self.settings = settings or {}
        self.actions = actions if actions is not None else HostActions()
        self.on_event = on_event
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
        self._notes = {}
        self._note_lock = threading.Lock()
        if getattr(self.actions, "device_store", None) is None:
            try:
                self.actions.device_store = self.devices
            except Exception:
                pass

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

    def wide_bind(self) -> bool:
        """True when the socket answers every interface, which is the default
        because a phone on the LAN has to reach it."""
        return self.host in ("0.0.0.0", "::", "")

    # -- pairing ------------------------------------------------------------
    def create_pairing_code(self) -> str:
        return self.pairing.create()

    def pair(self, code: str, label: str = "", client: str = "") -> tuple:
        if not self.pairing.consume(code):
            self.note("MOBILE", f"Pairing attempt from {client or 'an unknown address'} "
                                f"refused: wrong or expired code.")
            return False, ("That code is wrong or has expired. Get a new one on the computer: "
                           "Settings, Phone app, Pair a phone."), None
        token, record = self.devices.add(label)
        self.note("MOBILE", f"Paired a phone from {client or 'an unknown address'} "
                            f"as {record['label']} ({record['id']}).")
        return True, "paired", {"token": token, "device": record}

    # -- logging ------------------------------------------------------------
    def note(self, category: str, message: str, key: str = "", window: int = 300):
        """Write to the host log. A refused request is logged once per key per
        window, so a scan is visible without filling the disk."""
        now = time.time()
        if key:
            with self._note_lock:
                if now - float(self._notes.get(key, 0)) < window:
                    return
                self._notes[key] = now
        if self.on_event:
            try:
                self.on_event(category, message)
            except Exception:
                pass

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
            "bind": {"host": self.host, "port": self.port, "scheme": self.scheme(),
                     "wide": self.wide_bind()},
            "paired_devices": self.devices.count(),
            "remote_enabled": self.remote_enabled,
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
        if kind == "denied":
            app.note("MOBILE", f"Refused a request from {self.client_address[0]}: {reason}",
                     key="deny:" + str(self.client_address[0]))
        return kind, reason

    def _require_device(self, kind: str):
        app = self.server.app
        record = app.authenticate(self.headers)
        if record is None:
            app.note("MOBILE", "An unpaired device asked for "
                               f"{urlsplit(self.path).path} from "
                               f"{self.client_address[0]}.",
                     key="unpaired:" + str(self.client_address[0]), window=600)
            self._json(401, {"error": "unpaired",
                             "detail": ("Pair this phone from the computer: Settings, Phone app, "
                                        "Pair a phone.")})
            return None
        return record

    # -- routes -------------------------------------------------------------
    def do_GET(self):
        app = self.server.app
        kind, _reason = self._allowed()
        if kind == "denied":
            self._not_found()
            return
        path = urlsplit(self.path).path
        if path in STATIC_TYPES:
            self._send(200, STATIC_TYPES[path], asset_bytes(path))
            return
        if path == "/api/state":
            record = self._require_device(kind)
            if record is None:
                return
            self._json(200, app.payload(record, kind))
            return
        if path == "/api/job":
            if self._require_device(kind) is None:
                return
            self._json(200, app.actions.jobs.snapshot())
            return
        name = READ_ROUTES.get(path)
        if name is None:
            self._not_found()
            return
        if self._require_device(kind) is None:
            return
        method = getattr(app.actions, name, None)
        if method is None:
            self._not_found()
            return
        try:
            result = method()
        except Exception as exc:
            self._json(500, {"error": type(exc).__name__, "detail": str(exc)})
            return
        self._json(200, result if isinstance(result, dict) else {"result": result})

    def do_POST(self):
        app = self.server.app
        kind, _reason = self._allowed()
        if kind == "denied":
            self._not_found()
            return
        # A cross-site form cannot set a header and cannot survive the origin
        # check, so neither can be used to spend a pairing attempt or a rule.
        if self.headers.get("X-TBD-Client") != "mobile" or not app.same_origin(self.headers):
            self._json(403, {"ok": False,
                             "message": "This request did not come from the TBD app."})
            return
        path = urlsplit(self.path).path
        client = self.client_address[0]

        if path == "/api/pair":
            if app.limiter.blocked(client):
                app.note("MOBILE", f"Pairing from {client} blocked: too many attempts.",
                         key="pairlimit:" + client, window=600)
                self._json(429, {"error": "too many attempts",
                                 "detail": ("Wait a few minutes, then get a new code on the computer: "
                                        "Settings, Phone app, Pair a phone.")})
                return
            body = self._body()
            ok, message, result = app.pair(body.get("code", ""), body.get("label", ""), client)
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

        record = self._require_device(kind)
        if record is None:
            return

        if path == "/api/logout":
            app.devices.revoke(record.get("id", ""))
            app.note("MOBILE", f"Phone {record.get('label', '')} unpaired itself.")
            expired = f"{DEVICE_COOKIE}=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0"
            self._json(200, {"ok": True, "message": "This phone was unpaired."}, cookie=expired)
            return

        entry = MUTATIONS.get(path)
        if entry is None:
            self._not_found()
            return
        need = CAPABILITY_GATES.get(path)
        if need:
            caps = app.actions.capabilities()
            if not caps.get(need):
                self._json(409, {"ok": False, "error": "unsupported",
                                 "message": caps.get("detail") or
                                 "This host has no firewall backend TBD can control."})
                return
        if path == "/api/isolate" and kind == "remote":
            self._json(409, {"ok": False,
                             "message": ("Cutting the network would cut the tunnel this request "
                                         "came through, so it is only offered on the local "
                                         "network.")})
            return
        name, builder = entry
        try:
            args = builder(self._body())
        except Exception as exc:
            self._json(400, {"ok": False, "message": str(exc)})
            return
        method = getattr(app.actions, name, None)
        if method is None:
            self._not_found()
            return
        try:
            result = method(*args)
        except Exception as exc:
            self._json(500, {"ok": False, "message": f"{type(exc).__name__}: {exc}"})
            return
        if isinstance(result, tuple):
            ok = bool(result[0])
            message = str(result[1]) if len(result) > 1 else ""
            data = result[2] if len(result) > 2 else None
        else:
            ok, message, data = True, "Done.", result
        self._json(200 if ok else 400, {"ok": ok, "message": message, "data": data,
                                        "by": record.get("label", "")})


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
