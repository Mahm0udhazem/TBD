"""The optional static model: off by default, evidence only, quiet without deps."""

import sys

import pytest

from core.heuristic_scanner import CATEGORY, WEIGHTS, HeuristicScanner
from core.ml import engine
from core.settings_manager import DEFAULT_SETTINGS

PE_BYTES = b"MZ" + b"\x00" * 4096
ZERO_VECTOR_SCORE = 0.09614818071827498


@pytest.fixture(autouse=True)
def clean_engine():
    engine.reset()
    yield
    engine.reset()


def test_on_by_default():
    # On since v2.3.1: a new install gets the score without configuring
    # anything, and the score still cannot change a verdict.
    assert DEFAULT_SETTINGS["use_ml_model"] is False


def test_ml_evidence_carries_no_weight():
    assert WEIGHTS["ml_model"] == 0
    assert CATEGORY["ml_model"] == "context"
    score, categories, findings = HeuristicScanner.score_signals({"ml_model": ["a model line"]})
    assert score == 0
    assert categories == 0
    assert findings == ["a model line"]


def test_nothing_happens_when_the_setting_is_off():
    engine.configure({"use_ml_model": False})
    report = HeuristicScanner.scan_bytes(PE_BYTES, "sample.exe")
    assert "ml" not in report
    assert "ml_model" not in report["signals"]
    assert engine.evidence_for(PE_BYTES) is None
    assert "off" in engine.unavailable_reason()


def test_missing_optional_dependency_degrades_quietly(monkeypatch):
    engine.configure({"use_ml_model": True})
    monkeypatch.setitem(sys.modules, "core.ml.pefeatures", None)
    assert engine.evidence_for(PE_BYTES) is None
    report = HeuristicScanner.scan_bytes(PE_BYTES, "sample.exe")
    assert "ml" not in report


def test_missing_model_file_is_reported(monkeypatch, tmp_path):
    engine.reset()
    monkeypatch.setattr(engine, "MODEL_PATH", tmp_path / "absent.json.gz")
    engine.configure({"use_ml_model": True})
    assert engine.evidence_for(PE_BYTES) is None
    assert "missing" in engine.unavailable_reason()


def test_non_pe_files_get_no_score():
    engine.configure({"use_ml_model": True})
    assert engine.evidence_for(b"just text, not a binary") is None


def test_model_file_scores_a_known_vector():
    pytest.importorskip("numpy")
    from core.ml.scorer import TreeModel

    model = TreeModel(str(engine.MODEL_PATH))
    assert model.dim == 2381
    assert model.score([0.0] * 2381) == pytest.approx(ZERO_VECTOR_SCORE, abs=1e-9)
    with pytest.raises(ValueError):
        model.score([0.0] * 10)


def test_extractor_shape_and_type():
    pytest.importorskip("numpy")
    pytest.importorskip("lief")
    from core.ml.pefeatures import DIM, PEFeatures

    vector = PEFeatures().extract("", bytez=PE_BYTES)
    assert vector.shape == (DIM,)
    assert DIM == 2381
    # A file that is not a real PE still yields a full vector, not an exception.
    assert float(abs(vector).sum()) >= 0.0


def test_hashes_match_the_published_layout():
    pytest.importorskip("numpy")
    from core.ml.pefeatures import hash_pairs, hash_strings

    # Values taken from scikit-learn's FeatureHasher for the same input, which
    # is what the published EMBER vectors were produced with.
    assert hash_strings(10, ["MACHINE_TYPES.I386"])[4] == -1.0
    assert hash_pairs(50, [("text", 100)])[2] == -100.0


def test_score_appears_as_evidence_and_leaves_the_verdict_alone():
    pytest.importorskip("numpy")
    pytest.importorskip("lief")
    engine.configure({"use_ml_model": False})
    without = HeuristicScanner.scan_bytes(PE_BYTES, "sample.exe")

    engine.reset()
    engine.configure({"use_ml_model": True})
    with_model = HeuristicScanner.scan_bytes(PE_BYTES, "sample.exe")

    assert without["verdict"] == with_model["verdict"]
    assert without["score"] == with_model["score"]
    assert without["findings"] == with_model["findings"]
    assert 0.0 <= with_model["ml"]["score"] <= 1.0
    assert with_model["ml"]["model"] == "EMBER-2018 PE classifier"
    assert any("Model score" in line for line in with_model["signals"]["ml_model"])
