"""No external command may start with a window attached, or outside the helper."""

import re
from pathlib import Path

from core import spawn

ROOT = Path(__file__).resolve().parent.parent
# The elevation path is the one place a window is wanted: pkexec and UAC ask the
# user for a password, and hiding that would be a bug of a different kind.
ALLOWED = {ROOT / "core" / "spawn.py", ROOT / "core" / "privilege.py"}


def test_hidden_kwargs_are_empty_off_windows():
    if __import__("sys").platform != "win32":
        assert spawn.hidden_kwargs() == {}


def test_run_captures_output_and_returns_a_code():
    result = spawn.run(["echo", "hello"], timeout=10)
    assert result.returncode == 0
    assert "hello" in result.stdout


def test_run_times_out_instead_of_hanging():
    import subprocess

    try:
        spawn.run(["sleep", "5"], timeout=0.2)
    except subprocess.TimeoutExpired:
        return
    raise AssertionError("a slow command must time out, not block")


def test_every_spawn_goes_through_the_helper():
    offenders = []
    pattern = re.compile(r"subprocess\.(run|Popen|check_output|check_call|call)\(")
    for path in (ROOT / "core").glob("*.py"):
        if path in ALLOWED:
            continue
        for number, line in enumerate(path.read_text().splitlines(), 1):
            if pattern.search(line):
                offenders.append(f"{path.name}:{number}")
    assert not offenders, "these start processes without core.spawn: " + ", ".join(offenders)
