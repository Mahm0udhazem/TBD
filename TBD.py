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


VERSION_FILE_FLAG = "--version-file"


def write_version_file(argv: list) -> int:
    """Answer "which version is this binary" for a windowed build.

    The desktop build has no console, so `--version` prints into nothing. A
    build or a support script can ask the binary itself instead of trusting the
    tree it was built from, which is how 2.1.0 once shipped inside a v2.1.1 tag.
    """
    index = argv.index(VERSION_FILE_FLAG)
    target = argv[index + 1] if index + 1 < len(argv) else ""
    if not target:
        print("TBD: --version-file needs a path.", file=sys.stderr)
        return 2
    from core.version import __version__

    try:
        with open(target, "w", encoding="utf-8") as handle:
            handle.write(__version__ + "\n")
    except OSError as exc:
        print(f"TBD: could not write {target}: {exc}", file=sys.stderr)
        return 1
    return 0


def main(argv: list = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if VERSION_FILE_FLAG in argv:
        return write_version_file(argv)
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
