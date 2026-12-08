"""A support bundle must never carry a secret out of the machine."""

import json
import zipfile

from core import diagnostics


def test_redaction_covers_secret_names():
    payload = {
        "telegram": {"token": "123:abc", "chat_id": "42", "enabled": True},
        "feeds": {"auth_key": "k", "urls": []},
        "panel": {"token": "abc", "port": 8787},
        "definitions": {"key_pinned": True},
        "nested": [{"password": "hunter2"}],
    }
    cleaned = diagnostics._redact(payload)
    assert cleaned["telegram"]["token"] == "[removed]"
    assert cleaned["telegram"]["chat_id"] == "42"
    assert cleaned["feeds"]["auth_key"] == "[removed]"
    assert cleaned["panel"]["token"] == "[removed]"
    assert cleaned["definitions"]["key_pinned"] is True
    assert cleaned["nested"][0]["password"] == "[removed]"


def test_bundle_contains_no_secret(tmp_path, monkeypatch):
    monkeypatch.setattr(diagnostics, "collect", lambda log_path="", log_lines=200: {
        "version": "test",
        "platform": {"system": "x", "release": "y", "machine": "z", "python": "3"},
        "settings": diagnostics._redact({"telegram": {"token": "supersecret"}}),
        "quarantined_files": 0,
        "feeds": {"count": 0},
        "log_tail": [],
        "generated_at": "now",
        "redacted": "secrets removed",
    })
    path = diagnostics.build(str(tmp_path / "bundle.zip"))
    with zipfile.ZipFile(path) as bundle:
        assert set(bundle.namelist()) == {"diagnostics.json", "summary.txt"}
        text = bundle.read("diagnostics.json").decode()
        assert "supersecret" not in text
        assert "[removed]" in text
