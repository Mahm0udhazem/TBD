"""`tbd canary clean` must remove the decoy it finds, and say what it found.

Reported by hamids-ai-automations in issue #3: clean planted the decoys and
then deleted the files it had just written, so a decoy left by an earlier run
survived a command that printed "Canaries removed." These tests hold the
removal side of it, and the per-folder reporting that makes the exit code
worth reading.
"""

import json
from pathlib import Path

import pytest

from core import ransomware_shield
from core.cli import main
from core.ransomware_shield import RansomwareShield
from core.settings_manager import SettingsManager

FOLDERS = ("desktop", "documents", "downloads", "pictures")


@pytest.fixture()
def folders(tmp_path, monkeypatch):
    """The four default folders, pointed at tmp_path, and no shield running."""
    paths = {name: tmp_path / name for name in FOLDERS}
    # LOCATION_PATHS is resolved when the class is defined, so it has to be
    # patched before the instance exists: __init__ calls apply_locations().
    monkeypatch.setattr(RansomwareShield, "LOCATION_PATHS", dict(paths))
    monkeypatch.setattr(SettingsManager, "CONFIG_DIR", tmp_path / "config")
    monkeypatch.setattr(SettingsManager, "CONFIG_FILE", tmp_path / "config" / "settings.json")
    monkeypatch.setattr(RansomwareShield, "running_shield_processes",
                        classmethod(lambda cls: []))
    return paths


def _decoy(folder: Path) -> Path:
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / RansomwareShield.CANARY_NAME
    path.write_bytes(RansomwareShield.CANARY_CONTENT)
    return path


def test_clean_removes_a_decoy_an_earlier_run_left_behind(folders, monkeypatch, capsys):
    """The registry is per-process, so clean cannot use it to decide anything."""
    decoy = _decoy(folders["desktop"])

    def no_writes(self, data):
        raise AssertionError(f"clean wrote bytes to {self}")

    monkeypatch.setattr(Path, "write_bytes", no_writes)

    assert main(["canary", "clean"]) == 0
    assert not decoy.exists()
    out = capsys.readouterr().out
    assert "1 removed" in out
    assert "3 absent" in out


def test_missing_folder_is_absent_and_the_exit_code_stays_zero(folders, capsys):
    """~/Pictures is missing on plenty of healthy hosts; that is not an error."""
    assert not folders["pictures"].exists()

    assert main(["canary", "clean"]) == 0

    out = capsys.readouterr().out
    assert "4 absent" in out
    assert "could not be removed" not in out


def test_every_folder_is_named_with_its_outcome(folders, capsys):
    _decoy(folders["desktop"])

    assert main(["canary", "clean"]) == 0

    out = capsys.readouterr().out
    for name in FOLDERS:
        assert str(folders[name]) in out


def test_a_decoy_that_cannot_be_removed_exits_one(folders, monkeypatch, capsys):
    decoy = _decoy(folders["desktop"])
    real_unlink = Path.unlink

    def locked(self, missing_ok=False):
        if self == decoy:
            raise PermissionError(13, "The process cannot access the file")
        return real_unlink(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", locked)

    assert main(["canary", "clean"]) == 1

    out = capsys.readouterr().out
    assert "PermissionError" in out
    assert "could not be removed" in out
    assert decoy.exists()


def test_clean_json_carries_the_same_outcome_per_folder(folders, capsys):
    _decoy(folders["desktop"])

    assert main(["canary", "clean", "--json"]) == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["action"] == "clean"
    assert payload["ok"] is True
    assert payload["canary"] == RansomwareShield.CANARY_NAME
    assert len(payload["directories"]) == len(FOLDERS)
    for item in payload["directories"]:
        assert set(item) == {"dir", "path", "status", "error"}
    statuses = {Path(item["dir"]).name: item["status"] for item in payload["directories"]}
    assert statuses["desktop"] == "removed"
    assert statuses["pictures"] == "absent"


def test_clean_refuses_while_a_shield_is_running(folders, monkeypatch, capsys):
    """A running monitor re-plants the decoy it sees vanish, and alerts."""
    decoy = _decoy(folders["desktop"])
    monkeypatch.setattr(
        RansomwareShield, "running_shield_processes",
        classmethod(lambda cls: [{"pid": 4242, "name": "python3"}]),
    )

    assert main(["canary", "clean"]) == 2

    out = capsys.readouterr().out
    assert "4242" in out
    assert "Stop it first" in out
    assert decoy.exists()


def test_remove_canaries_does_not_read_the_registry(folders):
    shield = RansomwareShield()
    shield.plant_canaries()
    assert shield.get_canary_count() == len(FOLDERS)
    shield.canaries.clear()

    outcomes = shield.remove_canaries()

    assert [item["status"] for item in outcomes] == ["removed"] * len(FOLDERS)
    for name in FOLDERS:
        assert not (folders[name] / RansomwareShield.CANARY_NAME).exists()


def test_plant_reports_one_outcome_per_folder(folders):
    shield = RansomwareShield()

    outcomes = shield.plant_canaries()

    assert [item["status"] for item in outcomes] == ["planted"] * len(FOLDERS)
    assert shield.get_canary_count() == len(FOLDERS)
    for name in FOLDERS:
        assert (folders[name] / RansomwareShield.CANARY_NAME).exists()


def test_plant_names_the_folder_it_could_not_write(folders, capsys):
    """A folder that cannot take a decoy used to be swallowed in silence."""
    folders["documents"].parent.mkdir(parents=True, exist_ok=True)
    folders["documents"].write_text("not a folder")

    assert main(["canary", "plant"]) == 1

    out = capsys.readouterr().out
    assert "Planted 3 canary file(s)." in out
    assert str(folders["documents"]) in out
    assert "FileExistsError" in out


def test_plant_text_output_is_unchanged(folders, capsys):
    assert main(["canary", "plant"]) == 0

    lines = capsys.readouterr().out.splitlines()
    assert lines[0] == f"Planted {len(FOLDERS)} canary file(s)."
    assert len(lines) == len(FOLDERS) + 1
    for line, name in zip(lines[1:], FOLDERS):
        assert line == "  " + str(folders[name] / RansomwareShield.CANARY_NAME)


def test_plant_json_uses_the_same_shape_as_clean(folders, capsys):
    assert main(["canary", "plant", "--json"]) == 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["action"] == "plant"
    assert payload["ok"] is True
    for item in payload["directories"]:
        assert set(item) == {"dir", "path", "status", "error"}
        assert item["status"] == "planted"


@pytest.mark.parametrize("cmdline, expected", [
    (["python3", "/opt/TBD/TBD.py", "run"], True),
    (["python3", "/opt/TBD/TBD.py", "run", "--log", "/var/log/tbd.log"], True),
    (["/opt/TBD/TBD.py"], True),
    (["/usr/local/bin/tbd", "run"], True),
    (["python3", "TBD.py", "scan", "/tmp"], False),
    (["python3", "TBD.py", "canary", "clean"], False),
    (["python3", "TBD.py", "--version"], False),
    (["python3", "-m", "pytest"], False),
    ([], False),
])
def test_command_owns_shields(cmdline, expected):
    assert RansomwareShield.command_owns_shields(cmdline) is expected


def test_running_shield_processes_reads_command_lines(monkeypatch):
    import os

    class FakeProcess:
        def __init__(self, info):
            self.info = info

    monkeypatch.setattr(ransomware_shield.psutil, "process_iter", lambda attrs: [
        FakeProcess({"pid": os.getpid(), "name": "python3",
                     "cmdline": ["python3", "TBD.py", "canary", "clean"]}),
        FakeProcess({"pid": 5150, "name": "python3",
                     "cmdline": ["python3", "/opt/TBD/TBD.py", "run"]}),
        FakeProcess({"pid": 5151, "name": "python3",
                     "cmdline": ["python3", "TBD.py", "scan", "/tmp"]}),
        FakeProcess({"pid": 5152, "name": "TBD.exe", "cmdline": ["TBD.exe"]}),
        FakeProcess({"pid": 5153, "name": "python3", "cmdline": None}),
    ])

    found = RansomwareShield.running_shield_processes()

    assert [item["pid"] for item in found] == [5150, 5152]
