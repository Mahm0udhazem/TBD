"""YARA rule matching for TBD.

Rules live in signatures/signature-base (vendored, Detection Rule License 1.1).
The DRL requires messages based on a rule match to retain the rule author, so
every hit carries the rule name and its author meta.
"""
import os
import threading

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES_DIRS = [
    os.path.join(_ROOT, "signatures", "signature-base", "yara"),   # DRL 1.1
    os.path.join(_ROOT, "signatures", "reversinglabs", "yara"),    # MIT
]

# Rules that only tell us the file is suspicious or a known tool, not malware.
SUSPICIOUS_ONLY = {"suspicious", "generic", "hacktool", "info", "informational"}

_EXTERNALS = {"filepath": "", "filename": "", "extension": "", "filetype": "",
              "owner": "", "imphash": "", "md5": ""}

_lock = threading.Lock()
_rules = None
_stats = {}


def _compile():
    """Compile the vendored rules into one ruleset.

    One compiler instance keeps peak memory low; a ruleset per file costs
    several hundred MB. Files that fail to compile are skipped one at a time
    so a single bad rule does not take the whole set with it.
    """
    global _rules, _stats
    import yara
    if not any(os.path.isdir(d) for d in RULES_DIRS):
        _rules = None
        _stats = {"files": 0, "failed": 0}
        return
    filepaths = {}
    for root_dir in RULES_DIRS:
        for dirpath, _dirnames, filenames in os.walk(root_dir):
            for name in filenames:
                if name.endswith((".yar", ".yara")):
                    path = os.path.join(dirpath, name)
                    # Namespace by relative path so two sets with the same
                    # file name cannot collide.
                    key = os.path.relpath(path, _ROOT).replace(os.sep, "/")
                    filepaths[key] = path
    failed = []
    while True:
        try:
            _rules = yara.compile(filepaths=filepaths, externals=_EXTERNALS)
            break
        except yara.SyntaxError as exc:
            bad = getattr(exc, "filename", None)
            if bad and bad in filepaths:
                filepaths.pop(bad)
                failed.append(bad)
                continue
            raise
        except yara.Error:
            raise
    _stats = {"files": len(filepaths), "failed": len(failed)}


def available():
    try:
        import yara  # noqa: F401
    except ImportError:
        return False
    return any(os.path.isdir(d) for d in RULES_DIRS)


def load():
    global _rules
    if _rules is None:
        with _lock:
            if _rules is None:
                _compile()
    return _rules


def stats():
    load()
    return dict(_stats)


def _finding(match, meta_source=None):
    meta = match.meta or {}
    tags = [str(t).lower() for t in (match.tags or [])]
    meta_class = str(meta.get("level", "")).lower()
    level = "SUSPICIOUS"
    if meta_class not in SUSPICIOUS_ONLY and not any(t in SUSPICIOUS_ONLY for t in tags):
        level = "MALICIOUS"
    return {
        "rule": match.rule,
        "author": str(meta.get("author", "") or ""),
        "description": str(meta.get("description", "") or ""),
        "level": level,
        "tags": tags,
        "source": "yara",
    }


def match_bytes(data, filename="", filepath=""):
    """Match bytes already in memory, so a caller reads the file once."""
    rules = load()
    if not rules:
        return []
    import yara
    externals = dict(_EXTERNALS, filepath=filepath, filename=filename,
                     extension=os.path.splitext(filename)[1].lower())
    try:
        matches = rules.match(data=data, externals=externals, timeout=20)
    except (yara.Error, OSError):
        return []
    return [_finding(m) for m in matches]


def match_file(path):
    """Return a list of findings for one file. Never executes the sample."""
    rules = load()
    if not rules:
        return []
    import yara
    base = os.path.basename(path)
    ext = os.path.splitext(base)[1].lower()
    externals = dict(_EXTERNALS, filepath=path, filename=base, extension=ext)
    findings = []
    try:
        matches = rules.match(path, externals=externals, timeout=20)
    except (yara.Error, OSError):
        return []
    if True:
        for m in matches:
            meta = m.meta or {}
            tags = [str(t).lower() for t in (m.tags or [])]
            level = "SUSPICIOUS"
            meta_class = str(meta.get("level", "")).lower()
            if meta_class in SUSPICIOUS_ONLY or any(t in SUSPICIOUS_ONLY for t in tags):
                level = "SUSPICIOUS"
            else:
                level = "MALICIOUS"
            findings.append({
                "rule": m.rule,
                "author": str(meta.get("author", "") or ""),
                "description": str(meta.get("description", "") or ""),
                "level": level,
                "tags": tags,
                "source": "signature-base",
            })
    return findings
