"""The version lives in one file, and these tests keep it that way.

Two versions drifted apart in the same month. v2.3.0 was tagged while
core/version.py still said 2.2.1, so the build refused to release. The Windows
installer had carried its own literal for much longer: it said 2.0.0, so Apps &
features showed 2.0.0 while the app showed 2.3.1 and nothing complained.

The fix is that the installer takes the version from the build, and the build
reads it from core/version.py. These tests fail if a copy comes back.
"""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def _read(*parts):
    return (ROOT.joinpath(*parts)).read_text(encoding="utf-8")


def test_installer_has_no_version_of_its_own():
    iss = _read("installer", "tbd_installer.iss")
    literal = re.search(r'^\s*#define\s+MyAppVersion\s+"', iss, re.MULTILINE)
    assert literal is None, (
        "installer/tbd_installer.iss defines its own MyAppVersion again; it has "
        "to come from the build, or it will go stale against the app"
    )
    assert "#ifndef MyAppVersion" in iss, "the .iss must take MyAppVersion from the build"
    assert "#error" in iss, "a build with no version passed in must fail loudly, not guess"


def test_the_build_passes_the_version_from_version_py():
    workflow = _read(".github", "workflows", "build.yml")
    assert '"/DMyAppVersion=$expected"' in workflow, (
        "the Windows build must pass the version from core/version.py to ISCC"
    )
    assert "core/version.py" in workflow
    assert "DisplayVersion" in workflow, (
        "the Windows smoke test must read the version Windows shows in Apps & "
        "features; that is the copy that went stale unnoticed"
    )


def test_only_core_version_py_assigns_a_version():
    owners = []
    for path in sorted(ROOT.rglob("*.py")):
        if ".venv" in path.parts or "build" in path.parts:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        if re.search(r'^__version__\s*=', text, re.MULTILINE):
            owners.append(str(path.relative_to(ROOT)))
    assert owners == ["core/version.py"], f"the version is assigned in more than one place: {owners}"
