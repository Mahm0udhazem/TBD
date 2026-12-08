"""TBD entry point.

    python TBD.py                 the desktop interface
    python TBD.py status          headless commands, no Qt imported
    python TBD.py --cli --help    the same thing, spelled out

On a server with no display the interface cannot start, so the message says
what to run instead of failing with a Qt error.
"""

import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

CLI_COMMANDS = {
    "status", "doctor", "bench", "update", "run", "scan", "firewall", "ban", "quarantine", "canary",
    "feed", "vpn", "panel", "mobile", "service",
}


# Flags that mean the user wants the headless parser, not a window. Without
# this, `TBD.py --version` on a desktop opens the interface and ignores the
# flag, and on a server it prints the no-display message instead of a version.
CLI_FLAGS = {"--version", "-V", "--help", "-h"}


def wants_cli(argv: list) -> bool:
    if "--cli" in argv:
        return True
    for item in argv:
        if item in CLI_FLAGS:
            return True
        if item.startswith("-"):
            continue
        return item in CLI_COMMANDS
    return False


def has_display() -> bool:
    if os.name == "nt" or sys.platform == "darwin":
        return True
    return bool(os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY"))


def main(argv: list = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    forced = "--cli" in argv
    if forced:
        argv = [item for item in argv if item != "--cli"]

    if forced or wants_cli(argv):
        from core.cli import main as cli_main

        return cli_main(argv)

    if not has_display():
        print(
            "TBD: no display found, so the interface cannot start.\n"
            "Use the headless commands instead, for example:\n"
            "  python TBD.py doctor\n"
            "  python TBD.py status\n"
            "  python TBD.py run --log /var/log/tbd.log\n",
            file=sys.stderr,
        )
        return 2

    from ui.app import main as gui_main

    return gui_main()


if __name__ == "__main__":
    sys.exit(main())
