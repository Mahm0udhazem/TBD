"""Checks for the mobile companion: the auth model, the exposure rules, and
the API a phone actually talks to.

The panel tests next door prove the read-only page refuses public addresses.
These prove the app that replaces it on a phone is not reachable without a
paired device, cannot be made to act by another website, and refuses to serve
anything through a tunnel that was not switched on and is not over https.
"""

import http.client
import json
import os
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import pytest

from core import mobile
from core.mobile import (Actions, AttemptLimiter, DeviceStore, MobileApp,
                         PairingStore, classify_client, hash_secret)
from core.mobile_actions import JobRunner

ROOT = Path(__file__).resolve().parent.parent


# ------------------------------------------------------------------- fakes ---

class FakeFirewall:
    def __init__(self, available=True, ok=True):
        self.available = available
        self.ok = ok
        self.calls = []

    def capabilities(self):
        return {"available": self.available, "backend": "iptables" if self.available else "",
                "detail": "" if self.available else "No firewall backend on this host."}

    def add_rule(self, action, direction, program="", port="", protocol="tcp",
                 address="", label=""):
        self.calls.append({"action": action, "direction": direction, "address": address,
                           "label": label})
        if not self.ok:
            return False, "Administrator or root privileges are required.", []
        return True, "Rule added.", []


class FakeGuard:
    def __init__(self):
        self.lifted = []

    def unban(self, address):
        self.lifted.append(address)
        return True, "Ban lifted."


def state():
    return {
        "version": "2.2.0",
        "hostname": "srv",
        "uptime": "2h",
        "privileges": "standard user",
        "threats": 1,
        "canaries": 4,
        "quarantine": 2,
        "shields_running": "6/6",
        "status_text": "Threat detected",
        "events": ["2026-12-08 22:00 GUARD blocked 203.0.113.9"],
        "firewall": {"backend": "iptables", "enabled": True, "rules": [{"id": "x"}]},
        "bans": [{"ip": "203.0.113.9", "count": 7, "remaining": 900}],
    }


@pytest.fixture()
def app(tmp_path):
    firewall = FakeFirewall()
    guard = FakeGuard()
    instance = MobileApp(
        state_provider=state,
        port=0,
        host="127.0.0.1",
        actions=Actions(firewall, guard),
        devices_path=tmp_path / "devices.json",
        pairing_path=tmp_path / "pairing.json",
    )
    ok, message, _url = instance.start()
    assert ok, message
    instance.firewall = firewall
    instance.guard = guard
    yield instance
    instance.stop()


def request(instance, method, path, body=None, headers=None, port=None, secure=False):
    connection = http.client.HTTPConnection("127.0.0.1", port or instance.port, timeout=10)
    payload = None if body is None else json.dumps(body).encode("utf-8")
    merged = {"Content-Type": "application/json"}
    merged.update(headers or {})
    connection.request(method, path, body=payload, headers=merged)
    response = connection.getresponse()
    data = response.read()
    result = {
        "status": response.status,
        "headers": {key.lower(): value for key, value in response.getheaders()},
        "body": data,
    }
    connection.close()
    if "json" in result["headers"].get("content-type", ""):
        result["json"] = json.loads(data.decode("utf-8"))
    return result


def pair(instance, label="phone"):
    code = instance.create_pairing_code()
    result = request(instance, "POST", "/api/pair",
                     {"code": code, "label": label},
                     {"X-TBD-Client": "mobile"})
    assert result["status"] == 200, result["body"]
    cookie = result["headers"]["set-cookie"].split(";")[0]
    return cookie


# ------------------------------------------------------------------ secrets ---

def test_hash_secret_is_stable_and_does_not_leak_the_token():
    assert hash_secret("abc") == hash_secret("abc")
    assert hash_secret("abc") != hash_secret("abd")
    assert "abc" not in hash_secret("abc")
    assert len(hash_secret("abc")) == 64


def test_device_tokens_are_unique_and_long():
    first = mobile.new_device_token()
    second = mobile.new_device_token()
    assert first != second
    assert len(first) >= 40


# ------------------------------------------------------------------ devices ---

def test_device_store_keeps_only_hashes_and_reads_them_back(tmp_path):
    store = DeviceStore(tmp_path / "devices.json")
    token, record = store.add("iPhone")
    raw = (tmp_path / "devices.json").read_text(encoding="utf-8")
    assert token not in raw
    assert record["label"] == "iPhone"
    assert store.verify(token)["id"] == record["id"]
    assert store.verify("wrong-token") is None
    assert store.verify("") is None
    assert store.count() == 1


def test_device_file_is_private(tmp_path):
    store = DeviceStore(tmp_path / "devices.json")
    store.add("phone")
    mode = os.stat(tmp_path / "devices.json").st_mode & 0o777
    assert mode == 0o600


def test_revoked_device_stops_working(tmp_path):
    store = DeviceStore(tmp_path / "devices.json")
    token, record = store.add("phone")
    assert store.revoke(record["id"]) is True
    assert store.verify(token) is None
    assert store.revoke("dev-nope") is False


def test_device_list_never_includes_the_hash(tmp_path):
    store = DeviceStore(tmp_path / "devices.json")
    store.add("phone")
    listed = store.list()
    assert listed and "hash" not in listed[0]


# ------------------------------------------------------------------ pairing ---

def test_pairing_code_is_six_digits_and_single_use(tmp_path):
    store = PairingStore(tmp_path / "pairing.json")
    code = store.create()
    assert len(code) == 6 and code.isdigit()
    assert store.consume(code) is True
    assert store.consume(code) is False


def test_pairing_code_expires(tmp_path):
    store = PairingStore(tmp_path / "pairing.json", ttl=0)
    code = store.create()
    time.sleep(0.01)
    assert store.consume(code) is False


def test_pairing_code_burns_after_five_wrong_guesses(tmp_path):
    store = PairingStore(tmp_path / "pairing.json", attempts=5)
    code = store.create()
    for _ in range(4):
        assert store.consume("000000") is False
    assert store.pending() is True
    assert store.consume("000000") is False
    assert store.pending() is False
    assert store.consume(code) is False


def test_pairing_code_rejects_junk_without_crashing(tmp_path):
    store = PairingStore(tmp_path / "pairing.json")
    store.create()
    assert store.consume("") is False
    assert store.consume("abcdef") is False
    assert store.consume(None) is False


# ------------------------------------------------------------- rate limiting ---

def test_limiter_blocks_after_the_limit_and_resets():
    limiter = AttemptLimiter(limit=3, window_seconds=60)
    assert limiter.blocked("10.0.0.2") is False
    for _ in range(3):
        limiter.fail("10.0.0.2")
    assert limiter.blocked("10.0.0.2") is True
    assert limiter.blocked("10.0.0.3") is False
    limiter.reset("10.0.0.2")
    assert limiter.blocked("10.0.0.2") is False


def test_limiter_forgets_old_failures():
    limiter = AttemptLimiter(limit=2, window_seconds=0)
    limiter.fail("10.0.0.2")
    limiter.fail("10.0.0.2")
    assert limiter.blocked("10.0.0.2") is False


# ------------------------------------------------------------------ exposure ---

class Headers(dict):
    """Case-insensitive stand-in for the request headers."""

    def get(self, key, default=None):
        for name, value in self.items():
            if name.lower() == key.lower():
                return value
        return default


def test_a_phone_on_the_same_network_is_local():
    assert classify_client("192.168.1.20", Headers(), False)[0] == "local"
    assert classify_client("127.0.0.1", Headers(), False)[0] == "local"
    assert classify_client("::1", Headers(), False)[0] == "local"


def test_a_public_address_is_refused_even_with_a_token():
    kind, reason = classify_client("203.0.113.9", Headers(), True)
    assert kind == "denied"
    assert "own network" in reason


def test_a_tunnel_request_needs_remote_switched_on():
    headers = Headers({"X-Forwarded-For": "203.0.113.9", "X-Forwarded-Proto": "https"})
    kind, reason = classify_client("127.0.0.1", headers, False)
    assert kind == "denied"
    assert "Remote access is off" in reason


def test_a_tunnel_request_needs_https():
    headers = Headers({"CF-Connecting-IP": "203.0.113.9", "X-Forwarded-Proto": "http"})
    kind, reason = classify_client("127.0.0.1", headers, True)
    assert kind == "denied"
    assert "https" in reason


def test_a_cloudflare_visitor_header_counts_as_https():
    headers = Headers({"CF-Connecting-IP": "203.0.113.9",
                       "CF-Visitor": '{"scheme":"https"}'})
    assert classify_client("127.0.0.1", headers, True)[0] == "remote"


def test_a_local_request_without_forwarded_headers_stays_local():
    assert classify_client("10.0.0.5", Headers({"X-Forwarded-Proto": "https"}),
                           True)[0] == "local"


# ------------------------------------------------------------------ the app ---

def test_the_shell_is_an_installable_app(app):
    page = request(app, "GET", "/")
    assert page["status"] == 200
    html = page["body"].decode("utf-8")
    assert 'rel="manifest"' in html
    assert 'apple-touch-icon' in html
    assert "viewport" in html
    assert "__VERSION__" not in html
    assert page["headers"]["x-frame-options"] == "DENY"
    assert "frame-ancestors 'none'" in page["headers"]["content-security-policy"]


def test_the_manifest_names_icons_and_standalone_display(app):
    result = request(app, "GET", "/manifest.webmanifest")
    assert result["status"] == 200
    assert "manifest+json" in result["headers"]["content-type"]
    manifest = result["json"]
    assert manifest["display"] == "standalone"
    assert manifest["start_url"] == "/"
    sizes = [icon["sizes"] for icon in manifest["icons"]]
    assert "192x192" in sizes and "512x512" in sizes


def test_the_script_keeps_the_last_state_for_offline_opens(app):
    body = request(app, "GET", "/app.js")["body"].decode("utf-8")
    assert "tbd.lastState" in body
    assert "Offline" in body
    assert "serviceWorker" in body


def test_the_service_worker_is_served_as_javascript(app):
    result = request(app, "GET", "/sw.js")
    assert result["status"] == 200
    assert "javascript" in result["headers"]["content-type"]
    body = result["body"].decode("utf-8")
    assert "caches.open" in body
    assert "__VERSION__" not in body


def test_icons_are_real_png_files(app):
    for path in ("/icon-192.png", "/icon-512.png", "/apple-touch-icon.png"):
        result = request(app, "GET", path)
        assert result["status"] == 200
        assert result["body"][:8] == b"\x89PNG\r\n\x1a\n", path


def test_state_is_refused_without_a_paired_device(app):
    result = request(app, "GET", "/api/state")
    assert result["status"] == 401
    assert result["json"]["error"] == "unpaired"


def test_pairing_then_reading_state(app):
    cookie = pair(app)
    result = request(app, "GET", "/api/state", headers={"Cookie": cookie})
    assert result["status"] == 200
    payload = result["json"]
    assert payload["app"] == "tbd"
    assert payload["mode"] == "local"
    assert payload["state"]["threats"] == 1
    assert payload["device"]["label"] == "phone"
    assert payload["actions"]["block"] is True


def test_pairing_sets_an_http_only_strict_cookie(app):
    code = app.create_pairing_code()
    result = request(app, "POST", "/api/pair", {"code": code, "label": "pixel"},
                     {"X-TBD-Client": "mobile"})
    cookie = result["headers"]["set-cookie"]
    assert "HttpOnly" in cookie
    assert "SameSite=Strict" in cookie
    assert "Path=/" in cookie
    assert "Secure" not in cookie


def test_a_wrong_pairing_code_is_refused(app):
    app.create_pairing_code()
    result = request(app, "POST", "/api/pair", {"code": "000000"},
                     {"X-TBD-Client": "mobile"})
    assert result["status"] == 401
    assert "expired" in result["json"]["detail"]


def test_a_post_without_the_app_header_is_refused(app):
    code = app.create_pairing_code()
    result = request(app, "POST", "/api/pair", {"code": code})
    assert result["status"] == 403
    # The code is still unused, so a refused request cannot spend it.
    assert app.pairing.pending() is True


def test_a_post_from_another_origin_is_refused(app):
    cookie = pair(app)
    result = request(app, "POST", "/api/block", {"address": "203.0.113.9"},
                     {"X-TBD-Client": "mobile", "Cookie": cookie,
                      "Origin": "https://evil.example"})
    assert result["status"] == 403
    assert app.firewall.calls == []


def test_repeated_failures_are_rate_limited(app):
    app.create_pairing_code()
    for _ in range(8):
        result = request(app, "POST", "/api/pair", {"code": "000000"},
                         {"X-TBD-Client": "mobile"})
        assert result["status"] in (401, 429)
    result = request(app, "POST", "/api/pair", {"code": "000000"},
                     {"X-TBD-Client": "mobile"})
    assert result["status"] == 429


def test_blocking_an_address_goes_through_the_firewall(app):
    cookie = pair(app)
    result = request(app, "POST", "/api/block", {"address": "203.0.113.9"},
                     {"X-TBD-Client": "mobile", "Cookie": cookie})
    assert result["status"] == 200
    assert result["json"]["ok"] is True
    assert app.firewall.calls == [{"action": "block", "direction": "in",
                                   "address": "203.0.113.9", "label": "mobile"}]


def test_blocking_refuses_junk_and_explains_why(app):
    cookie = pair(app)
    result = request(app, "POST", "/api/block", {"address": "not-an-address"},
                     {"X-TBD-Client": "mobile", "Cookie": cookie})
    assert result["status"] == 400
    assert "not an IP address" in result["json"]["message"]
    assert app.firewall.calls == []


def test_blocking_is_refused_when_there_is_no_firewall(tmp_path):
    instance = MobileApp(state_provider=state, port=0, host="127.0.0.1",
                         actions=Actions(FakeFirewall(available=False), FakeGuard()),
                         devices_path=tmp_path / "d.json",
                         pairing_path=tmp_path / "p.json")
    ok, message, _ = instance.start()
    assert ok, message
    try:
        cookie = pair(instance)
        result = request(instance, "POST", "/api/block", {"address": "203.0.113.9"},
                         {"X-TBD-Client": "mobile", "Cookie": cookie})
        assert result["status"] == 409
        assert result["json"]["error"] == "unsupported"
        listing = request(instance, "GET", "/api/state", headers={"Cookie": cookie})
        assert listing["json"]["actions"]["block"] is False
    finally:
        instance.stop()


def test_lifting_a_ban_reaches_the_guard(app):
    cookie = pair(app)
    result = request(app, "POST", "/api/unban", {"address": "203.0.113.9"},
                     {"X-TBD-Client": "mobile", "Cookie": cookie})
    assert result["status"] == 200
    assert app.guard.lifted == ["203.0.113.9"]


def test_actions_need_a_paired_device(app):
    result = request(app, "POST", "/api/block", {"address": "203.0.113.9"},
                     {"X-TBD-Client": "mobile"})
    assert result["status"] == 401
    assert app.firewall.calls == []


def test_unpairing_stops_the_cookie_working(app):
    cookie = pair(app)
    result = request(app, "POST", "/api/logout", {},
                     {"X-TBD-Client": "mobile", "Cookie": cookie})
    assert result["status"] == 200
    assert "Max-Age=0" in result["headers"]["set-cookie"]
    assert request(app, "GET", "/api/state", headers={"Cookie": cookie})["status"] == 401


def test_a_tunnel_request_is_invisible_while_remote_is_off(app):
    result = request(app, "GET", "/", headers={"X-Forwarded-For": "203.0.113.9",
                                               "X-Forwarded-Proto": "https"})
    assert result["status"] == 404


def test_a_tunnel_request_over_http_is_invisible(app):
    app.remote_enabled = True
    result = request(app, "GET", "/api/state",
                     headers={"X-Forwarded-For": "203.0.113.9",
                              "X-Forwarded-Proto": "http"})
    assert result["status"] == 404


def test_a_paired_phone_can_read_state_through_the_tunnel(app):
    app.remote_enabled = True
    code = app.create_pairing_code()
    result = request(app, "POST", "/api/pair", {"code": code, "label": "phone"},
                     {"X-TBD-Client": "mobile", "X-Forwarded-For": "203.0.113.9",
                      "X-Forwarded-Proto": "https"})
    assert result["status"] == 200
    assert "Secure" in result["headers"]["set-cookie"]
    cookie = result["headers"]["set-cookie"].split(";")[0]
    listing = request(app, "GET", "/api/state",
                      headers={"Cookie": cookie, "X-Forwarded-For": "203.0.113.9",
                               "X-Forwarded-Proto": "https"})
    assert listing["status"] == 200
    assert listing["json"]["mode"] == "remote"
    assert listing["headers"]["strict-transport-security"]


def test_unknown_paths_are_404(app):
    cookie = pair(app)
    assert request(app, "GET", "/etc/passwd")["status"] == 404
    assert request(app, "GET", "/api/nope")["status"] == 404
    assert request(app, "POST", "/api/nope", {},
                   {"X-TBD-Client": "mobile", "Cookie": cookie})["status"] == 404
    assert request(app, "POST", "/api/nope", {},
                   {"X-TBD-Client": "mobile"})["status"] == 401


def test_state_read_failure_is_reported_not_hidden():
    def broken():
        raise RuntimeError("boom")

    instance = MobileApp(state_provider=broken, port=0, host="127.0.0.1",
                         devices_path=Path(tempfile.mkdtemp()) / "d.json",
                         pairing_path=Path(tempfile.mkdtemp()) / "p.json")
    ok, message, _ = instance.start()
    assert ok, message
    try:
        cookie = pair(instance)
        result = request(instance, "GET", "/api/state", headers={"Cookie": cookie})
        assert result["status"] == 200
        assert "RuntimeError" in result["json"]["state"]["error"]
    finally:
        instance.stop()


# ---------------------------------------------------------------------- tls ---

def _self_signed(directory):
    cryptography = pytest.importorskip("cryptography")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    import datetime

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "tbd.local")])
    now = datetime.datetime.now(datetime.timezone.utc)
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=1))
        .sign(key, hashes.SHA256())
    )
    cert_path = Path(directory) / "cert.pem"
    key_path = Path(directory) / "key.pem"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    return cert_path, key_path


def test_https_serving_and_hsts(tmp_path):
    cert_path, key_path = _self_signed(tmp_path)
    instance = MobileApp(state_provider=state, port=0, host="127.0.0.1",
                         devices_path=tmp_path / "d.json", pairing_path=tmp_path / "p.json",
                         tls_cert=str(cert_path), tls_key=str(key_path))
    ok, message, url = instance.start()
    assert ok, message
    assert url.startswith("https://")
    try:
        context = ssl._create_unverified_context()
        connection = http.client.HTTPSConnection("127.0.0.1", instance.port,
                                                 context=context, timeout=10)
        connection.request("GET", "/manifest.webmanifest")
        response = connection.getresponse()
        body = response.read()
        headers = {key.lower(): value for key, value in response.getheaders()}
        connection.close()
        assert response.status == 200
        assert json.loads(body.decode("utf-8"))["short_name"] == "TBD"
        assert headers["strict-transport-security"].startswith("max-age=")
    finally:
        instance.stop()


def test_a_missing_certificate_is_refused_not_ignored(tmp_path):
    instance = MobileApp(port=0, host="127.0.0.1",
                         devices_path=tmp_path / "d.json",
                         pairing_path=tmp_path / "p.json",
                         tls_cert=str(tmp_path / "missing.pem"),
                         tls_key=str(tmp_path / "missing.key"))
    ok, message, _url = instance.start()
    assert ok is False
    assert "TLS" in message


# ------------------------------------------------------------------ settings ---

def test_settings_carry_a_mobile_section():
    from core.settings_manager import DEFAULT_SETTINGS, NESTED, SettingsManager

    assert "mobile" in DEFAULT_SETTINGS
    assert "mobile" in NESTED
    mobile_defaults = DEFAULT_SETTINGS["mobile"]
    assert mobile_defaults["enabled"] is False
    assert mobile_defaults["remote_enabled"] is False
    assert mobile_defaults["port"] == 8788
    merged = SettingsManager._merge({"mobile": {"enabled": True}})
    assert merged["mobile"]["enabled"] is True
    assert merged["mobile"]["port"] == 8788
    assert merged["mobile"]["remote_enabled"] is False


# ---------------------------------------------------------------------- cli ---

def _cli(args, env_extra=None):
    env = dict(os.environ)
    env.update(env_extra or {})
    return subprocess.run([sys.executable, "TBD.py", "mobile"] + args, cwd=str(ROOT),
                          capture_output=True, text=True, env=env, timeout=60)


def _config_env(tmp_path):
    # XDG on Linux, APPDATA on Windows: both, so the child never writes to the
    # real settings file.
    return {"XDG_CONFIG_HOME": str(tmp_path), "APPDATA": str(tmp_path)}


def test_cli_status_reports_the_port(tmp_path):
    env = _config_env(tmp_path)
    result = _cli(["status", "--json"], env)
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload["port"] == 8788
    assert payload["paired_devices"] == 0
    assert payload["remote"] is False


def test_cli_pair_prints_a_six_digit_code(tmp_path):
    env = _config_env(tmp_path)
    result = _cli(["pair"], env)
    assert result.returncode == 0, result.stderr
    assert "Pairing code:" in result.stdout
    code = result.stdout.split("Pairing code:")[1].split()[0]
    assert len(code) == 6 and code.isdigit()
    assert (tmp_path / "TBD" / "mobile_pairing.json").exists()


def test_cli_devices_and_revoke(tmp_path):
    env = _config_env(tmp_path)
    store = DeviceStore(tmp_path / "TBD" / "mobile_devices.json")
    _token, record = store.add("pixel")
    listed = _cli(["devices", "--json"], env)
    assert listed.returncode == 0, listed.stderr
    devices = json.loads(listed.stdout)["devices"]
    assert devices[0]["label"] == "pixel"
    revoked = _cli(["revoke", record["id"]], env)
    assert revoked.returncode == 0, revoked.stderr
    assert DeviceStore(tmp_path / "TBD" / "mobile_devices.json").count() == 0


# ------------------------------------------------------------ every route ---

class StubActions:
    """Answers each route with its own name, so these tests are about routing,
    auth and the gates rather than about what the host does."""

    def __init__(self):
        self.calls = []
        self.jobs = JobRunner()
        self.device_store = None

    def capabilities(self):
        return {"block": True, "lift_ban": True, "rules": True, "programs": True,
                "allow_rules": False, "firewall": "iptables", "detail": "",
                "vpn": True, "vpn_killswitch": True}

    def network(self): return {"backend": "iptables", "rules": [], "programs": []}
    def quarantine(self): return {"items": [], "count": 0}
    def processes(self): return {"processes": [], "total": 0}
    def feeds_status(self): return {"available": True, "count": 1}
    def update(self): return {"installed": True}
    def canary(self): return {"available": True, "count": 0}
    def shields(self): return {"available": True, "items": []}
    def vpn(self): return {"supported": False, "tunnels": []}
    def settings_view(self): return {"available": True, "settings": {}, "secrets_set": {}}
    def devices(self): return {"devices": [], "count": 0}
    def log(self): return {"lines": []}
    def doctor(self): return {"ok": True, "checks": []}
    def service_unit(self): return {"unit": "[Unit]"}

    def block(self, address):
        self.calls.append(("block", address))
        return True, "Rule added.", None

    def update_settings(self, patch):
        self.calls.append(("settings", patch))
        return True, "Saved.", {"applied": ["auto_kill"], "refused": []}

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)

        def recorder(*args):
            self.calls.append((name, args))
            return True, name + " done.", {"echo": list(args)}
        return recorder


@pytest.fixture()
def stub(tmp_path):
    actions = StubActions()
    notes = []
    instance = MobileApp(state_provider=state, port=0, host="127.0.0.1",
                         actions=actions, devices_path=tmp_path / "d.json",
                         pairing_path=tmp_path / "p.json",
                         on_event=lambda category, message: notes.append((category, message)))
    ok, message, _url = instance.start()
    assert ok, message
    instance.notes = notes
    yield instance
    instance.stop()


@pytest.mark.parametrize("path", sorted(mobile.READ_ROUTES))
def test_every_read_route_needs_a_paired_device(stub, path):
    assert request(stub, "GET", path)["status"] == 401
    cookie = pair(stub)
    result = request(stub, "GET", path, headers={"Cookie": cookie})
    assert result["status"] == 200
    assert isinstance(result["json"], dict)


@pytest.mark.parametrize("path", sorted(mobile.MUTATIONS))
def test_every_mutation_needs_the_app_header(stub, path):
    cookie = pair(stub)
    result = request(stub, "POST", path, {}, {"Cookie": cookie})
    assert result["status"] == 403
    assert stub.actions.calls == []


@pytest.mark.parametrize("path", sorted(mobile.MUTATIONS))
def test_every_mutation_reaches_an_action(stub, path):
    cookie = pair(stub)
    result = request(stub, "POST", path, {}, {"X-TBD-Client": "mobile", "Cookie": cookie})
    assert result["status"] in (200, 400), result["body"]
    assert stub.actions.calls, path


def test_job_route_reports_the_runner(stub):
    cookie = pair(stub)
    result = request(stub, "GET", "/api/job", headers={"Cookie": cookie})
    assert result["status"] == 200
    assert result["json"]["state"] == "idle"


def test_shield_route_passes_name_and_state(stub):
    cookie = pair(stub)
    request(stub, "POST", "/api/shield", {"name": "behavioral", "enabled": False},
            {"X-TBD-Client": "mobile", "Cookie": cookie})
    assert ("shield_set", ("behavioral", False)) in stub.actions.calls


def test_settings_route_passes_the_patch(stub):
    cookie = pair(stub)
    result = request(stub, "POST", "/api/settings",
                     {"settings": {"auto_kill": True}},
                     {"X-TBD-Client": "mobile", "Cookie": cookie})
    assert result["status"] == 200
    assert ("settings", {"auto_kill": True}) in stub.actions.calls


def test_isolate_is_refused_through_a_tunnel(stub):
    stub.remote_enabled = True
    code = stub.create_pairing_code()
    result = request(stub, "POST", "/api/pair", {"code": code},
                     {"X-TBD-Client": "mobile", "X-Forwarded-For": "203.0.113.9",
                      "X-Forwarded-Proto": "https"})
    cookie = result["headers"]["set-cookie"].split(";")[0]
    denied = request(stub, "POST", "/api/isolate", {},
                     {"X-TBD-Client": "mobile", "Cookie": cookie,
                      "X-Forwarded-For": "203.0.113.9", "X-Forwarded-Proto": "https"})
    assert denied["status"] == 409
    assert "cut the tunnel" in denied["json"]["message"]
    local = request(stub, "POST", "/api/isolate", {},
                    {"X-TBD-Client": "mobile", "Cookie": cookie})
    assert local["status"] == 200
    assert any(name == "isolate" for name, _args in stub.actions.calls)


def test_capability_gate_answers_409_before_the_action(tmp_path):
    actions = StubActions()

    def no_programs():
        return {"block": True, "lift_ban": True, "rules": True, "programs": False,
                "firewall": "iptables", "detail": "This backend cannot name a program."}

    actions.capabilities = no_programs
    instance = MobileApp(state_provider=state, port=0, host="127.0.0.1", actions=actions,
                         devices_path=tmp_path / "d.json", pairing_path=tmp_path / "p.json")
    ok, message, _url = instance.start()
    assert ok, message
    try:
        cookie = pair(instance)
        result = request(instance, "POST", "/api/program/block", {"path": "/usr/bin/x"},
                         {"X-TBD-Client": "mobile", "Cookie": cookie})
        assert result["status"] == 409
        assert result["json"]["error"] == "unsupported"
        assert "cannot name a program" in result["json"]["message"]
        assert actions.calls == []
    finally:
        instance.stop()


def test_the_payload_says_how_wide_the_socket_is(tmp_path):
    for host, wide in (("0.0.0.0", True), ("127.0.0.1", False)):
        instance = MobileApp(state_provider=state, port=0, host=host, actions=StubActions(),
                             devices_path=tmp_path / f"{wide}.json",
                             pairing_path=tmp_path / f"{wide}-p.json")
        ok, message, _url = instance.start()
        assert ok, message
        try:
            cookie = pair(instance)
            payload = request(instance, "GET", "/api/state", headers={"Cookie": cookie})["json"]
            assert payload["bind"]["wide"] is wide
            assert payload["bind"]["port"] == instance.port
        finally:
            instance.stop()


def test_a_refused_pairing_is_written_to_the_host_log(stub):
    stub.create_pairing_code()
    request(stub, "POST", "/api/pair", {"code": "000000"}, {"X-TBD-Client": "mobile"})
    assert any("refused" in message and "Pairing" in message
               for _category, message in stub.notes)


def test_a_paired_phone_is_written_to_the_host_log(stub):
    pair(stub)
    assert any("Paired a phone" in message for _category, message in stub.notes)


def test_a_scan_from_outside_is_logged_once_not_every_time(stub):
    for _ in range(5):
        request(stub, "GET", "/", headers={"X-Forwarded-For": "203.0.113.9",
                                           "X-Forwarded-Proto": "https"})
    refusals = [message for _category, message in stub.notes if "Refused a request" in message]
    assert len(refusals) == 1


def test_an_unpaired_device_is_logged_once_not_every_poll(stub):
    for _ in range(6):
        request(stub, "GET", "/api/state")
    hits = [message for _category, message in stub.notes if "unpaired device" in message]
    assert len(hits) == 1
