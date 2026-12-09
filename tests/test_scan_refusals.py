"""A scan must never report full coverage of files it refused to open.

Reported by hamids-ai-automations in issue #2: the refusal was correct, the
summary was not. These tests hold the reporting side of it.
"""

import json
import os

import pytest

from core.cli import classify_refusal, main


@pytest.fixture()
def tree(tmp_path):
    root = tmp_path / "demo"
    root.mkdir()
    (root / "a.txt").write_text("hello\n")
    (root / "b.txt").write_text("world\n")
    (root / "link.txt").symlink_to("/etc/passwd")
    os.mkfifo(root / "pipe.txt")
    return root


def test_refusals_are_counted_by_reason_on_stderr(tree, capsys):
    assert main(["scan", str(tree)]) == 0
    captured = capsys.readouterr()
    assert "Scanned 2 file(s)" in captured.out
    assert "2 file(s) not scanned" in captured.err
    assert "1 symbolic link" in captured.err
    assert "1 not a regular file" in captured.err
    # The per-path detail belongs in --json, not in a terminal.
    assert "link.txt" not in captured.err


def test_json_carries_every_refused_path_with_a_reason(tree, capsys):
    assert main(["scan", str(tree), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    reasons = {item["path"].rsplit("/", 1)[-1]: item["reason"] for item in payload["skipped"]}
    assert reasons["link.txt"] == "symbolic link"
    assert reasons["pipe.txt"] == "not a regular file"
    assert payload["scanned"] == 2


def test_skipped_paths_are_recorded_as_given(tree, capsys, monkeypatch):
    monkeypatch.chdir(tree.parent)
    assert main(["scan", "demo", "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    for item in payload["skipped"]:
        assert item["path"].startswith("demo/"), item["path"]
        assert not item["path"].startswith("/")


def test_the_scan_root_is_not_a_refusal(tmp_path, capsys):
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "one.txt").write_text("x\n")
    assert main(["scan", str(clean)]) == 0
    captured = capsys.readouterr()
    assert "not scanned" not in captured.err
    assert "Scanned 1 file(s)" in captured.out


def test_a_fifo_named_directly_is_a_refusal_not_a_missing_path(tmp_path, capsys):
    pipe = tmp_path / "named-pipe"
    os.mkfifo(pipe)
    assert main(["scan", str(pipe), "--json"]) == 0
    captured = capsys.readouterr()
    payload = json.loads(captured.out)
    assert payload["skipped"] == [{"path": str(pipe), "reason": "not a regular file"}]
    assert "Not found" not in captured.err


def test_clean_tree_still_exits_zero_with_refusals(tree):
    assert main(["scan", str(tree)]) == 0


def test_classify_refusal_names_each_case(tree):
    assert classify_refusal(tree / "link.txt") == "symbolic link"
    assert classify_refusal(tree / "pipe.txt") == "not a regular file"
    assert classify_refusal(tree / "a.txt") == ""
    assert classify_refusal(tree / "missing.txt") == "not found"
    assert classify_refusal(tree) == "directory"


@pytest.mark.skipif(os.geteuid() == 0, reason="root can read anything")
def test_unreadable_file_is_named(tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("x\n")
    secret.chmod(0o000)
    try:
        assert classify_refusal(secret) == "unreadable"
    finally:
        secret.chmod(0o600)
