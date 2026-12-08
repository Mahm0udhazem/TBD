"""A failed feed source must read as failed, and the light claim must be a number."""

import json

from core import bench
from core.feeds import Feeds


def test_every_source_failing_is_a_failure(tmp_path, monkeypatch):
    feeds = Feeds(tmp_path)
    monkeypatch.setattr(Feeds, "_fetch",
                        lambda self, url, timeout, key="": (False, "HTTP 410 Gone"))
    ok, message, count = feeds.sync(["https://a.example/list", "https://b.example/list"])
    assert ok is False
    assert count == 0
    assert "410" in message
    assert not (tmp_path / "blocklist.json").exists()


def test_one_failing_source_is_named_and_still_fails(tmp_path, monkeypatch):
    feeds = Feeds(tmp_path)

    def fetch(self, url, timeout, key=""):
        if "good" in url:
            return True, "1.2.3.4\n5.6.7.8\n"
        return False, "HTTP 410 (needs an Auth-Key)"

    monkeypatch.setattr(Feeds, "_fetch", fetch)
    ok, message, count = feeds.sync(["https://good.example/list", "https://bad.example/list"])
    assert ok is False
    assert count == 2
    assert "bad.example" in message
    assert (tmp_path / "blocklist.json").exists()
    status = feeds.status()
    assert status["count"] == 2
    assert status["failures"][0]["url"].endswith("/list")


def test_a_cache_that_halves_is_not_replaced(tmp_path, monkeypatch):
    feeds = Feeds(tmp_path)
    feeds._write({"10.0.0.%d" % index for index in range(10)}, ["https://good.example/x"])
    monkeypatch.setattr(Feeds, "_fetch",
                        lambda self, url, timeout, key="": (True, "1.2.3.4\n5.6.7.8\n"))
    ok, message, count = feeds.sync(["https://good.example/x"])
    assert ok is False
    assert "Refusing" in message
    assert Feeds(tmp_path).load()["count"] == 10


def test_auth_key_comes_from_the_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("TBD_ABUSE_KEY", "secret-key")
    assert Feeds(tmp_path)._auth_key() == "secret-key"


def test_bench_reports_every_metric():
    metrics = bench.run(seconds=0.5, megabytes=1)
    for key in ("rss_mb", "idle_cpu_pct", "scan_mb_s", "inspect_ms", "ok", "failures"):
        assert key in metrics
    assert metrics["thresholds"]["scan_mb_s"] == 30.0
    assert metrics["scan_mb_s"] > 0
    assert isinstance(metrics["ok"], bool)
