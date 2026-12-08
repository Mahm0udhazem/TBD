"""Render the interface to PNG files for review and for the README.

Development tool, not part of the shipped application. It loads the same QML
the app loads, walks the pages, and writes one image per page so layout can be
checked by looking instead of by describing.

    python scripts/capture_previews.py --out preview --width 1440 --height 900
    python scripts/capture_previews.py --out preview/qa --width 420 --height 780
    python scripts/capture_previews.py --out preview/ar --lang ar

No display? Use the offscreen platform, which is what CI and this sandbox use:

    QT_QPA_PLATFORM=offscreen python scripts/capture_previews.py

--demo fills the firewall, ban and tunnel cards with sample rows so their
layout can be reviewed on a machine with no firewall backend. The images are
then a layout preview, not a screenshot of a real host, and the file name says
so.
"""

import argparse
import os
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

os.environ.setdefault("QT_QUICK_CONTROLS_STYLE", "Basic")

from PySide6.QtCore import QCoreApplication, QEventLoop, QTimer, QUrl  # noqa: E402
from PySide6.QtGui import QGuiApplication  # noqa: E402
from PySide6.QtQml import QQmlApplicationEngine  # noqa: E402
from PySide6.QtQuick import QQuickWindow  # noqa: E402
import shiboken6  # noqa: E402

# The app normally asks the OS to elevate at startup. Previews never need it,
# and the flag also stops a password prompt appearing mid-capture.
if "--tbd-elevated" not in sys.argv:
    sys.argv.append("--tbd-elevated")

PAGES = [
    "overview", "network", "scanner", "processes",
    "activity", "quarantine", "settings", "about",
]

DEMO_FIREWALL = {
    "backend": "iptables",
    "enabled": True,
    "detail": "TBD chains are hooked into INPUT and OUTPUT.",
    "warning": "",
    "can_edit": True,
    "program_rules": False,
    "allow_rules": False,
    "port_rules": True,
    "address_rules": True,
    "profiles": [{"name": "input", "enabled": True}, {"name": "output", "enabled": True}],
    "default_policy": {"in": "accept", "out": "accept"},
    "rules": [
        {"id": "ec289444c0", "action": "block", "direction": "in", "port": "22",
         "protocol": "tcp", "address": "45.9.1.2", "program": "", "label": "bruteforce"},
        {"id": "7c82320525", "action": "block", "direction": "out", "port": "4444",
         "protocol": "tcp", "address": "", "program": "", "label": ""},
        {"id": "a1b2c3d4e5", "action": "block", "direction": "in", "port": "",
         "protocol": "any", "address": "185.220.101.0/24", "program": "", "label": "scan range"},
    ],
}

DEMO_BANS = [
    {"ip": "45.9.1.2", "count": 12, "remaining": 2760, "rule_id": "ec289444c0"},
    {"ip": "103.84.238.7", "count": 7, "remaining": 900, "rule_id": "ff01aa22bb"},
]

DEMO_VPN = {
    "supported": True,
    "reason": "",
    "config_dir": "/etc/wireguard",
    "tunnels": [
        {"name": "wg0", "active": True, "peers": [{"public_key": "x", "handshake": "1m ago"}]},
        {"name": "wg1", "active": False, "peers": []},
    ],
}


def apply_demo(bridge):
    """Sample rows so the network cards can be reviewed without a firewall."""
    bridge._firewall_state = dict(DEMO_FIREWALL)
    bridge._bans = list(DEMO_BANS)
    bridge._vpn = dict(DEMO_VPN)
    bridge._fw_command = ("iptables -A TBD-IN -p tcp -s 45.9.1.2 --dport 22 "
                          "-m comment --comment tbd:ec289444c0 bruteforce -j DROP")
    bridge.firewallChanged.emit()
    bridge.bansChanged.emit()
    bridge.vpnChanged.emit()


def settle(milliseconds):
    loop = QEventLoop()
    QTimer.singleShot(milliseconds, loop.quit)
    loop.exec()


def as_quick_window(obj):
    """The engine hands back a plain QWindow wrapper; cast it to QQuickWindow."""
    if isinstance(obj, QQuickWindow):
        return obj
    return shiboken6.wrapInstance(shiboken6.getCppPointer(obj)[0], QQuickWindow)


def grab(root, path: Path) -> bool:
    """Render the window to a PNG and wait until the file is on disk."""
    window = as_quick_window(root)
    image = window.grabWindow()
    if image is None or image.isNull():
        return False
    return bool(image.save(str(path)))


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(ROOT / "preview"))
    parser.add_argument("--width", type=int, default=1440)
    parser.add_argument("--height", type=int, default=900)
    parser.add_argument("--lang", default=None, choices=["en", "ar"])
    parser.add_argument("--theme", default=None, choices=["dark", "light"])
    parser.add_argument("--pages", default="")
    parser.add_argument("--onboarding", action="store_true")
    parser.add_argument("--prefix", default="")
    parser.add_argument("--demo", action="store_true",
                        help="fill network cards with sample rows for layout review")
    args, _unknown = parser.parse_known_args()

    from ui.app import Bridge

    app = QGuiApplication(sys.argv)
    bridge = Bridge()
    if args.lang:
        bridge.applyLanguage(args.lang)
    if args.theme:
        bridge.applyTheme(args.theme)

    engine = QQmlApplicationEngine()
    engine.rootContext().setContextProperty("bridge", bridge)
    engine.load(QUrl.fromLocalFile(str(ROOT / "ui" / "qml" / "main.qml")))
    if not engine.rootObjects():
        print("QML failed to load", file=sys.stderr)
        return 1
    root = engine.rootObjects()[0]
    root.resize(args.width, args.height)
    root.setProperty("visible", True)
    bridge.setFirstRun(False)
    bridge.start()
    settle(1400)

    if args.demo:
        bridge._firewall_timer.stop()

    out_dir = Path(args.out)
    out_dir.mkdir(parents=True, exist_ok=True)
    tag = f"{args.width}x{args.height}"
    written = []

    if args.onboarding:
        bridge.setFirstRun(True)
        settle(700)
        path = out_dir / f"{args.prefix}onboarding_{tag}.png"
        if grab(root, path):
            written.append(path)
        bridge.setFirstRun(False)
        settle(300)
    else:
        wanted = [item.strip() for item in args.pages.split(",") if item.strip()] or PAGES
        for name in wanted:
            if name not in PAGES:
                continue
            root.setProperty("page", name)
            bridge.setPage(name)
            settle(700)
            if args.demo and name == "network":
                apply_demo(bridge)
                settle(300)
            path = out_dir / f"{args.prefix}{name}_{tag}.png"
            if grab(root, path):
                written.append(path)
            else:
                print("could not capture " + name, file=sys.stderr)

    bridge.stopAll()
    QCoreApplication.processEvents()
    for path in written:
        print(path)
    return 0 if written else 1


if __name__ == "__main__":
    sys.exit(main())
