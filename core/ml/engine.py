"""Optional static classifier score, off unless the user turns it on.

The score is context evidence. It never changes a verdict on its own and it can
never quarantine anything: only a hash match or a named family rule does that.
Everything here degrades quietly. If the optional dependencies are missing, the
model file is absent, or the file is not a PE, the scan simply carries no model
line, and the reason is available from :func:`unavailable_reason`.
"""

import threading
from pathlib import Path

MODEL_PATH = Path(__file__).with_name("model.json.gz")
MODEL_NAME = "EMBER-2018 PE classifier"
INSTALL_HINT = "install the optional dependencies with: pip install numpy lief"
# The score at which the scan summary mentions the file. It is the threshold
# that held a 1% false-positive rate on the EMBER test split, so a file above
# it is worth a look, not a verdict.
ATTENTION_SCORE = 0.91

_state = {
    "enabled": False,
    "deps_missing": False,
    "model": None,
    "error": None,
    "loaded": False,
}
_lock = threading.Lock()


def configure(settings):
    """Apply the user's setting. Loading is deferred until the first scan."""
    enabled = bool((settings or {}).get("use_ml_model", False))
    _state["enabled"] = enabled
    if enabled:
        _load()
    return enabled


def is_enabled():
    return bool(_state["enabled"])


def probe_dependencies():
    """None when scoring can work, or the reason it cannot.

    Checked before a scan rather than during one: the tree model itself needs
    nothing but the standard library, so a missing numpy only showed up as a
    silent None from score_bytes, and the settings row had nothing to report.
    """
    try:
        import numpy  # noqa: F401
    except ImportError as exc:
        return "the model needs numpy (%s)" % exc
    try:
        from core.ml import pefeatures  # noqa: F401
    except ImportError as exc:
        return "the model needs numpy (%s)" % exc
    return None


def _load():
    with _lock:
        if _state["loaded"]:
            return _state["model"]
        _state["loaded"] = True
        reason = probe_dependencies()
        if reason:
            _state["error"] = reason
            return None
        try:
            from core.ml.scorer import TreeModel
            _state["model"] = TreeModel(str(MODEL_PATH))
        except ImportError as exc:  # numpy or LIEF missing
            _state["error"] = "the model needs %s (%s)" % (INSTALL_HINT, exc)
        except FileNotFoundError:
            _state["error"] = "the model file is missing: %s" % MODEL_PATH.name
        except Exception as exc:  # corrupt model, out of memory, anything else
            _state["error"] = "the model could not be loaded: %s" % exc
        return _state["model"]


def unavailable_reason():
    """Why there is no score, or None when the model is ready."""
    if not _state["enabled"]:
        return "the classifier is off (Settings: use the static model score)"
    if _load() is None:
        return _state["error"] or "the model is unavailable"
    return None


def score_bytes(data):
    """Model score for a PE file, or None when it cannot be produced."""
    if not _state["enabled"]:
        return None
    if not data[:2] == b"MZ":
        return None  # the model was trained on PE files only
    model = _load()
    if model is None:
        return None
    if _state["deps_missing"]:
        return None  # do not retry a failing import on every file in a scan
    try:
        from core.ml.pefeatures import PEFeatures
    except ImportError as exc:
        _state["deps_missing"] = True
        _state["error"] = "the model needs %s (%s)" % (INSTALL_HINT, exc)
        return None
    try:
        vector = PEFeatures().extract("", bytez=data)
        return float(model.score(vector))
    except Exception as exc:
        _state["error"] = "the model could not score this file: %s" % exc
        return None


def evidence_for(data):
    """A finding line for the scan report, or None when there is nothing to say."""
    score = score_bytes(data)
    if score is None:
        return None
    return {
        "score": round(score, 4),
        "model": MODEL_NAME,
        "text": (
            "Model score %.2f of 1.00 from the %s (context only: it cannot "
            "change the verdict and cannot quarantine)" % (score, MODEL_NAME)
        ),
    }


def reset():
    """Forget the cached model. Used by the tests."""
    with _lock:
        _state.update({"model": None, "error": None, "loaded": False,
                       "enabled": False, "deps_missing": False})
