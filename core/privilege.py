"""
Privilege helper for TBD.

On every platform the application asks the operating system to elevate it when
it starts. Elevation is always granted through the normal OS prompt (UAC,
pkexec, etc.) - there is no silent bypass and no credential handling here.
"""

import os
import sys
import subprocess

ELEVATED_FLAG = "--tbd-elevated"


def is_admin() -> bool:
    if os.name == "nt":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return os.geteuid() == 0


def _child_arguments() -> list:
    if getattr(sys, "frozen", False):
        return list(sys.argv[1:]) + [ELEVATED_FLAG]
    return [sys.executable] + list(sys.argv) + [ELEVATED_FLAG]


def ensure_privileges() -> bool:
    """
    Restart with elevated privileges if needed.

    Returns True when the current process should continue normally, or False
    when an elevated replacement has been launched and this process should exit.
    If the OS prompt is declined or unavailable, the app keeps running with
    reduced functionality instead of crashing.
    """
    if ELEVATED_FLAG in sys.argv or is_admin():
        return True

    args = _child_arguments()

    if os.name == "nt":
        try:
            import ctypes
            params = " ".join('"%s"' % str(a) for a in args)
            result = ctypes.windll.shell32.ShellExecuteW(
                None, "runas", sys.executable, params, None, 1
            )
            if int(result) > 32:
                return False
        except Exception:
            pass
        return True

    # Linux and macOS: pkexec shows a native authentication prompt.
    try:
        subprocess.Popen(["pkexec", sys.executable] + args)
        return False
    except Exception:
        return True
