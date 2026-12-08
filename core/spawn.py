"""Start external programs without ever showing a window.

On Windows a child process started without CREATE_NO_WINDOW gets a console of
its own, and it lands in front of whatever the user is doing. A guard that reads
the event log every few seconds then flashes `wevtutil.exe` over someone's work
all day. It looks broken, and on a machine where nothing else behaves that way
it looks like the thing it is supposed to protect them from.

Every external command TBD runs goes through this module, so the flag is set in
one place instead of being remembered at each call site.
"""

import subprocess
import sys

CREATE_NO_WINDOW = 0x08000000
STARTF_USESHOWWINDOW = 0x00000001
SW_HIDE = 0


def hidden_kwargs() -> dict:
    """The keyword arguments that keep a child process invisible."""
    if sys.platform != "win32":
        return {}
    info = subprocess.STARTUPINFO()
    info.dwFlags |= STARTF_USESHOWWINDOW
    info.wShowWindow = SW_HIDE
    return {"startupinfo": info, "creationflags": CREATE_NO_WINDOW}


def run(command, timeout: float = 25, capture: bool = True, text: bool = True,
        check: bool = False, input_text: str = ""):
    """Run a command to completion with no window and no inherited console."""
    kwargs = {
        "capture_output": capture,
        "text": text,
        "timeout": timeout,
        "check": check,
    }
    if input_text:
        kwargs["input"] = input_text
    else:
        # A child that inherits our stdin can block waiting on a console that
        # is not there once the window is hidden.
        kwargs["stdin"] = subprocess.DEVNULL
    kwargs.update(hidden_kwargs())
    return subprocess.run(command, **kwargs)


def popen(command, **kwargs):
    """Start a command in the background with no window."""
    kwargs.setdefault("stdin", subprocess.DEVNULL)
    kwargs.setdefault("stdout", subprocess.DEVNULL)
    kwargs.setdefault("stderr", subprocess.DEVNULL)
    kwargs.update(hidden_kwargs())
    return subprocess.Popen(command, **kwargs)
