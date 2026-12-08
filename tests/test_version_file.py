"""The built binary must be able to say which version it carries."""

import TBD
from core.version import __version__


def test_version_file_written(tmp_path):
    target = tmp_path / "version.txt"
    assert TBD.main(["--version-file", str(target)]) == 0
    assert target.read_text().strip() == __version__


def test_version_file_needs_a_path(tmp_path):
    assert TBD.main(["--version-file"]) == 2


def test_version_file_reports_an_unwritable_path(tmp_path):
    assert TBD.main(["--version-file", str(tmp_path)]) == 1
