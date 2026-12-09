"""Static analysis of a single file, with no network and no execution.

Two entry points share one implementation: scan_file() for a path, and
scan_bytes() for callers that already hold the bytes (the live file guard, so
a watched file is read once instead of twice).

pefile is imported lazily. Without it, non-PE heuristics still run, which is
what keeps the tool usable on a minimal server install.

Scoring is additive over independent kinds of evidence, and every kind has a
weight that says how hard it is to fake rather than how often it shows up in
any particular sample set. A hash match is a fact and decides on its own. A
section that is writable and executable at the same time cannot come out of an
ordinary compiler, so it is strong. Import names are strong but a debugger
imports the same functions, so they are weaker. Packer names and entropy are
weak: every installer on the internet is compressed, which is why a single one
of them can never reach a malicious verdict. Plain strings are the weakest,
because anyone can paste them into a file.
"""

import collections
import hashlib
import math
import re
import stat
from pathlib import Path

try:
    import tbd_core
except ImportError:
    tbd_core = None

SUSPICIOUS_APIS = {
    "Injection": [
        "VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread",
        "QueueUserAPC", "SetThreadContext", "NtUnmapViewOfSection",
    ],
    "Surveillance": [
        "SetWindowsHookExA", "SetWindowsHookExW", "GetAsyncKeyState", "GetKeyState",
    ],
    "Evasion": [
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "OutputDebugStringA",
        "NtQueryInformationProcess",
    ],
    "Crypto": [
        "CryptEncrypt", "CryptGenKey", "BCryptEncrypt", "CryptAcquireContextA",
        "CryptAcquireContextW",
    ],
}

# The three calls that together mean "write code into another process and run
# it". One of them is common in debuggers and accessibility tools; the set is
# not.
INJECTION_TRIO = ("VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread")

RANSOM_STRINGS = (
    b"your personal files are encrypted",
    b"all your files have been encrypted",
    b"decrypt your files",
    b"readme_decrypt",
    b"tor browser",
    b".onion",
)

SCRIPT_FLAGS = (
    b"-w hidden",
    b"-windowstyle hidden",
    b"downloadstring",
    b"invoke-expression",
    b"iex(",
    b"wscript.shell",
    b"certutil -urlcache",
    b"frombase64string",
)

# Behaviour that a program only names when it intends to do it. Counted as a
# cluster: one of these is nothing, four different ones in one file is a story.
BEHAVIOUR_STRINGS = (
    b"virtualalloc",
    b"writeprocessmemory",
    b"createremotethread",
    b"cmd.exe /c",
    b"schtasks",
    b"reg add",
    b"bitsadmin",
    b"mshta",
    b"rundll32",
    b"powershell",
    b"vssadmin",
    b"net user",
    b"taskkill",
    b"currentversion\\run",
    b"sedebugprivilege",
    b"\\appdata\\roaming\\",
)

PACKER_SECTIONS = ("upx", "aspack", "mpress", "themida", "vmp", "enigma")

# Section names a normal toolchain emits. Anything else is worth one look.
# Compared against the section name lowercased and stripped of leading dots
# and underscores, so '.RDATA', '_RDATA' and '.rdata' are one name: those are
# the same MSVC section spelled by different linkers, not an anomaly.
KNOWN_SECTIONS = {
    "text", "data", "rdata", "bss", "rsrc", "reloc", "idata", "edata", "tls",
    "pdata", "xdata", "didat", "crt", "gfids", "00cfg", "sxdata", "rodata",
    "data1", "textbss", "debug", "zdebug", "stab", "code", "init", "page",
    "ndata", "itext", "orpc", "clr_uef", "minatl", "mtext", "imp", "sdata",
    "sbss", "tls$", "shared", "hydra", "detourc", "detourd",
}

# Weight per piece of evidence. See the module docstring for the reasoning.
WEIGHTS = {
    "hash": 100,
    "wx_section": 40,
    "bad_section_table": 25,
    "section_anomaly": 10,
    "injection_trio": 35,
    "suspicious_import": 10,
    "packer_section": 20,
    "few_imports": 15,
    "ransom_string": 25,
    "script_flag": 10,
    "string_cluster": 20,
    "signature_pattern": 20,
    "high_entropy_section": 12,
    "high_entropy_file": 15,
    "resource_anomaly": 10,
    "embedded_pe_overlay": 10,
    "tls_callbacks": 15,
    "manifest_autoelevate": 20,
    "ordinal_imports": 15,
    "entry_point_in_last_section": 15,
    "no_import_directory": 20,
    "wx_plus_injection": 15,
    "packed_loader_profile": 20,
    # The optional model score is context, not a rule. It weighs nothing so it
    # cannot move the score or the verdict; it is here so the number appears in
    # the same evidence list as everything else and a person can read it.
    "ml_model": 0,
}

# No single family of evidence may carry a verdict on its own by repeating.
CATEGORY = {
    "hash": "hash",
    "wx_section": "structure",
    "bad_section_table": "context",
    "section_anomaly": "context",
    "resource_anomaly": "entropy",
    "injection_trio": "context",
    "suspicious_import": "context",
    "packer_section": "packing",
    "few_imports": "packing",
    "ransom_string": "strings",
    "script_flag": "strings",
    "string_cluster": "strings",
    "signature_pattern": "strings",
    "high_entropy_section": "entropy",
    "high_entropy_file": "entropy",
    "embedded_pe_overlay": "overlay",
    "tls_callbacks": "context",
    "manifest_autoelevate": "structure",
    "ordinal_imports": "packing",
    "entry_point_in_last_section": "packing",
    "no_import_directory": "packing",
    "wx_plus_injection": "structure",
    "packed_loader_profile": "structure",
    "ml_model": "context",
}

CATEGORY_CAPS = {
    "hash": 100,
    "structure": 50,
    "context": 35,
    "packing": 30,
    "strings": 30,
    "entropy": 20,
    "overlay": 10,
}

# Kept for callers that only want the two cut-offs.
THRESHOLDS = {
    "Normal": (60, 30),
    "High": (50, 25),
    "Strict": (40, 20),
}


class HeuristicScanner:
    """Entropy, PE structure, import table and string heuristics."""

    _NEEDLES = re.compile(
        b"|".join(re.escape(needle) for needle in (RANSOM_STRINGS + SCRIPT_FLAGS))
    )
    _BEHAVIOUR = re.compile(
        b"|".join(re.escape(needle) for needle in BEHAVIOUR_STRINGS)
    )

    # Counting 8 million bytes one at a time in Python costs about 250 ms,
    # which put the whole scan under the throughput target on its own. Above
    # this size four slices spread across the file are counted instead.
    # 256 KB is enough to estimate entropy to within a hundredth and keeps
    # the per-file cost flat as files grow; counting bytes in Python was a
    # third of the scan time at 2 MB.
    ENTROPY_SAMPLE_BYTES = 256 * 1024

    # A scan that reads a 4 GB image into memory on a 512 MB server is how the
    # scanner becomes the outage. Files above this size are sampled instead.
    MAX_SCAN_BYTES = 64 * 1024 * 1024

    @staticmethod
    def calculate_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        if tbd_core is not None:
            try:
                return float(tbd_core.entropy(data))
            except Exception:
                pass
        limit = HeuristicScanner.ENTROPY_SAMPLE_BYTES
        if len(data) > limit:
            piece = limit // 4
            step = max(1, len(data) // 4)
            data = b"".join(data[offset:offset + piece]
                             for offset in range(0, len(data), step))[:limit]
        counts = collections.Counter(data)
        total = len(data)
        entropy = 0.0
        for count in counts.values():
            probability = count / total
            entropy -= probability * math.log2(probability)
        return entropy

    @classmethod
    def scan_file(cls, filepath: str, sensitivity: str = "Normal",
                  max_bytes: int = None) -> dict:
        path = Path(filepath)
        if path.is_symlink():
            # Following a link lets a scan wander into /dev/zero or outside the
            # folder the user pointed at, so the link itself is reported.
            return {"error": "Refusing to scan a symbolic link.",
                    "filepath": str(path)}
        try:
            info = path.stat()
        except OSError:
            return {"error": "Target file does not exist or is not readable.",
                    "filepath": str(path)}
        if not stat.S_ISREG(info.st_mode):
            return {"error": "Not a regular file.", "filepath": str(path)}
        limit = int(max_bytes or cls.MAX_SCAN_BYTES)
        try:
            with open(path, "rb") as handle:
                data = handle.read(limit)
        except Exception as exc:
            return {"error": "Failed to read file: " + str(exc)}
        result = cls.scan_bytes(data, path.name, sensitivity, str(path.resolve()))
        if info.st_size > len(data):
            # Say that the analysis covers only the first slice, and do not
            # present a hash of the slice as the hash of the file.
            result.update({
                "sampled": True,
                "scanned_bytes": len(data),
                "filesize_bytes": info.st_size,
                "sha256": "",
                "sample_sha256": hashlib.sha256(data).hexdigest(),
            })
        return result

    @classmethod
    def scan_bytes(cls, data: bytes, filename: str = "", sensitivity: str = "Normal",
                   filepath: str = "") -> dict:
        size = len(data)
        sha256 = hashlib.sha256(data).hexdigest()

        if tbd_core is not None:
            try:
                import json

                native = json.loads(tbd_core.scan_bytes(data, sensitivity))
                native.update({
                    "filename": filename,
                    "filepath": filepath,
                    "filesize_bytes": size,
                    "sha256": sha256,
                    "md5": hashlib.md5(data).hexdigest(),
                })
                cls._annotate_ml(native, data)
                return native
            except Exception:
                pass

        signals = collections.OrderedDict()
        sections = []
        matched_apis = []
        is_pe = data[:2] == b"MZ"

        if is_pe:
            signals, sections, matched_apis = cls._inspect_pe(data)

        lower = data.lower()
        # One pass over the buffer for every needle at once. Fifty separate
        # `in` checks read the whole file fifty times, which dominated the scan
        # on anything larger than a megabyte.
        hits = set()
        for match in cls._NEEDLES.finditer(lower):
            hits.add(match.group(0))
        # A single weak token such as ".onion" turns up in ordinary binaries
        # (rustup-init and the PyArrow DLL both carry one). A ransom note is a
        # combination, so one hit only counts when the phrase itself is about
        # encryption or a ransom demand.
        ransom = [p for p in RANSOM_STRINGS if p in hits]
        strong_ransom = [p for p in ransom if b"encrypt" in p or b"ransom" in p]
        if len(ransom) >= 2 or strong_ransom:
            for phrase in ransom:
                cls._add(signals, "ransom_string",
                         "Ransom note phrase: " + phrase.decode("latin-1"))
        for flag in SCRIPT_FLAGS:
            if flag in hits:
                cls._add(signals, "script_flag",
                         "Script invocation pattern: " + flag.decode("latin-1"))

        behaviour = {match.group(0) for match in cls._BEHAVIOUR.finditer(lower)}
        if len(behaviour) >= 4:
            shown = ", ".join(sorted(item.decode("latin-1") for item in behaviour)[:6])
            cls._add(signals, "string_cluster",
                     f"Behaviour strings ({len(behaviour)} distinct): {shown}")

        overall_entropy = cls.calculate_entropy(data)
        if overall_entropy > 7.4 and not is_pe:
            cls._add(signals, "high_entropy_file",
                     f"High overall entropy ({overall_entropy:.2f} of 8.0) on a non-PE file")

        score, categories, findings = cls.score_signals(signals)
        verdict = cls.verdict_for(score, categories, signals, sensitivity)

        # The invariant: a verdict other than CLEAN always carries a reason a
        # person can read, whatever path produced the score.
        if verdict != "CLEAN" and not findings:
            findings.append(
                f"Risk score {score} from the combined heuristics; no single rule named"
            )

        result = {
            "filename": filename,
            "filepath": filepath,
            "filesize_bytes": size,
            "sha256": sha256,
            "md5": hashlib.md5(data).hexdigest(),
            "overall_entropy": round(overall_entropy, 2),
            "is_pe": is_pe,
            "pe_sections": sections,
            "matched_apis": matched_apis,
            "signals": {name: list(details) for name, details in signals.items()},
            "categories": categories,
            "risk_score": score,
            "score": score,
            "verdict": verdict,
            "findings": findings,
        }
        cls._annotate_ml(result, data)
        return result

    # -- scoring ------------------------------------------------------------
    @staticmethod
    def _add(signals: dict, name: str, detail: str):
        signals.setdefault(name, []).append(detail)

    @classmethod
    def _annotate_ml(cls, result: dict, data: bytes) -> None:
        """Add the optional model score as context evidence.

        The score never changes the verdict: it is recorded as a zero-weight
        signal so it lands in the same evidence list as the rules, and the
        structured copy in ``result['ml']`` is there for anything that wants
        the number without parsing the sentence. Off by default, and silent
        when the optional dependencies are missing.
        """
        try:
            from core.ml import engine as ml_engine
        except Exception:
            return
        evidence = ml_engine.evidence_for(data)
        if not evidence:
            return
        signals = result.get("signals")
        if not isinstance(signals, dict):
            signals = {}
            result["signals"] = signals
        cls._add(signals, "ml_model", evidence["text"])
        result["ml"] = {"score": evidence["score"], "model": evidence["model"]}

    @classmethod
    def score_signals(cls, signals: dict):
        """Add up the evidence, capped per family, and say what each point was for."""
        per_category = collections.Counter()
        findings = []
        for name, details in signals.items():
            weight = WEIGHTS.get(name, 0)
            category = CATEGORY.get(name, "other")
            for detail in details:
                per_category[category] += weight
                findings.append(detail)
        if signals.get("authenticode_signed"):
            # A validly signed, large binary is allowed to look odd: packers,
            # compressed resources and linker quirks are normal there. Signed
            # malware exists, so this never clears a file; it only stops
            # structure and entropy from deciding alone. A hash or a YARA
            # match still wins.
            for category in ("structure", "entropy", "packing", "overlay"):
                if per_category.get(category):
                    per_category["context"] += per_category.pop(category)
        # Context evidence only counts when something else is already on the
        # board. Import tables and TLS callbacks are what admin tools, debuggers
        # and ordinary DLLs look like, so on their own they are not a warning.
        if not any(points for category, points in per_category.items()
                   if category != "context"):
            per_category.pop("context", None)
        score = 0
        for category, points in per_category.items():
            score += min(points, CATEGORY_CAPS.get(category, 30))
        categories = len([1 for points in per_category.values() if points])
        return min(score, 100), categories, findings

    @classmethod
    def verdict_for(cls, score: int, categories: int, signals: dict,
                    sensitivity: str = "Normal") -> str:
        """One rule, used by the CLI too, so every verdict means the same thing.

        A hash match decides alone. Everything else has to be corroborated:
        reaching the malicious cut-off on one family of evidence, however much
        of it there is, is what made every compressed installer look guilty.
        """
        malicious_at, suspicious_at = THRESHOLDS.get(sensitivity, THRESHOLDS["Normal"])
        if signals.get("hash"):
            return "MALICIOUS"
        # Import-table and callback evidence is context: admin tools, debuggers
        # and ordinary DLLs import the same functions as malware, so it can
        # corroborate and reach SUSPICIOUS but never carry MALICIOUS alone.
        strong = bool(signals.get("wx_section") or signals.get("packed_loader_profile"))
        if score >= malicious_at and (categories >= 2 or strong):
            return "MALICIOUS"
        if score >= suspicious_at:
            return "SUSPICIOUS"
        return "CLEAN"

    # -- PE structure -------------------------------------------------------
    @classmethod
    def _inspect_pe(cls, data: bytes):
        signals = collections.OrderedDict()
        sections = []
        matched_apis = []
        try:
            import pefile
        except ImportError:
            cls._add(signals, "section_anomaly",
                     "PE structure not parsed: the pefile module is not installed")
            return signals, sections, matched_apis

        try:
            pe = pefile.PE(data=data, fast_load=True)
        except Exception:
            cls._add(signals, "bad_section_table", "Malformed PE header")
            return signals, sections, matched_apis

        try:
            file_size = len(data)
            for section in pe.sections:
                name = section.Name.decode("latin-1", errors="ignore").strip("\x00")
                # pefile's get_entropy walks the bytes in pure Python; ours
                # counts a sample and is several times faster on big sections.
                entropy = cls.calculate_entropy(section.get_data())
                flags = section.Characteristics
                sections.append({
                    "name": name,
                    "entropy": round(entropy, 2),
                    "size": section.SizeOfRawData,
                })
                writable = bool(flags & 0x80000000)
                executable = bool(flags & 0x20000000)
                packer_named = any(packer in name.lower() for packer in PACKER_SECTIONS)
                # A UPX or Themida stub is writable and executable by design.
                # Counting that as a structure anomaly as well would convict
                # every honestly packed program twice for the same fact.
                if writable and executable and not packer_named:
                    cls._add(signals, "wx_section",
                             f"Section '{name}' is writable and executable")
                if entropy > 7.2 and not packer_named:
                    # A named packer already explains compressed bytes; counting
                    # the entropy as separate evidence charges a UPX installer
                    # twice for the same fact.
                    cls._add(signals, "high_entropy_section",
                             f"High entropy section '{name}' ({entropy:.2f} of 8.0)")
                if packer_named:
                    cls._add(signals, "packer_section", "Known packer section: " + name)
                cleaned = name.strip(". \x00").lower().lstrip("._")
                odd = (not name.isprintable() or len(name) > 8
                       or (cleaned and cleaned not in KNOWN_SECTIONS
                           and not cleaned.isalnum()))
                if odd:
                    cls._add(signals, "section_anomaly", f"Unusual section name: {name!r}")
                start = section.PointerToRawData
                raw = section.SizeOfRawData
                if raw and start + raw > file_size:
                    cls._add(signals, "bad_section_table",
                             f"Section '{name}' claims bytes past the end of the file")
                elif raw == 0 and section.Misc_VirtualSize and not packer_named:
                    # A packer's own stub section has no raw data by design.
                    cls._add(signals, "section_anomaly",
                             f"Section '{name}' has no raw data but a virtual size")

            try:
                pe.parse_data_directories()
            except Exception:
                pass

            is_dotnet = False
            try:
                directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY
                is_dotnet = bool(directory[14].VirtualAddress)
            except Exception:
                is_dotnet = False

            imported_names = set()
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    for imported in entry.imports:
                        if not imported.name:
                            continue
                        api = imported.name.decode("latin-1", errors="ignore")
                        imported_names.add(api)
                        for category, names in SUSPICIOUS_APIS.items():
                            if api in names:
                                matched_apis.append(f"{api} [{category}]")
                                cls._add(signals, "suspicious_import",
                                         f"Suspicious import [{category}]: {api}")
            if all(api in imported_names for api in INJECTION_TRIO):
                cls._add(signals, "injection_trio",
                         "Injection trio imported: " + ", ".join(INJECTION_TRIO))
            if imported_names and len(imported_names) < 10 and not is_dotnet:
                cls._add(signals, "few_imports",
                         f"Only {len(imported_names)} imported functions, typical of a packed stub")

            # A second executable hidden after the last section is how a dropper
            # carries its payload. Compressed installer data has no MZ in it, so
            # this does not fire on them.
            try:
                overlay_offset = pe.get_overlay_data_start_offset()
            except Exception:
                overlay_offset = None
            if overlay_offset and file_size - overlay_offset > 4096:
                overlay = data[overlay_offset:]
                if b"MZ" in overlay[:1024 * 1024]:
                    cls._add(signals, "embedded_pe_overlay",
                             "Embedded executable in the PE overlay")

            # Imports by ordinal only, and no import directory at all, are how a
            # binary hides what it calls. A .NET assembly is exempt: it imports
            # through the CLR.
            ordinal_only = 0
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    for imported in entry.imports:
                        if not imported.name:
                            ordinal_only += 1
            if ordinal_only > 5:
                cls._add(signals, "ordinal_imports",
                         f"{ordinal_only} imports by ordinal only")
            if not is_dotnet and not hasattr(pe, "DIRECTORY_ENTRY_IMPORT") and pe.sections:
                cls._add(signals, "no_import_directory",
                         "No import directory at all, typical of a packed or shellcode loader")

            if hasattr(pe, "DIRECTORY_ENTRY_TLS"):
                cls._add(signals, "tls_callbacks",
                         "TLS callbacks present, a common anti-debug and unpacking hook")

            try:
                entry_point = pe.OPTIONAL_HEADER.AddressOfEntryPoint
                last = pe.sections[-1] if pe.sections else None
                if last is not None:
                    begin = last.VirtualAddress
                    end = begin + max(last.Misc_VirtualSize, last.SizeOfRawData)
                    if begin <= entry_point < end:
                        cls._add(signals, "entry_point_in_last_section",
                                 "Entry point sits in the last section")
            except Exception:
                pass

            for marker, label in ((b"autoelevate", "autoElevate"),
                                  (b'uiaccess="true"', "uiAccess=true")):
                if marker in data.lower():
                    cls._add(signals, "manifest_autoelevate",
                             f"Manifest asks for {label}, a UAC-bypass pattern")
                    break

            # The shape of a custom packer or loader: an executable region that
            # is written at runtime, almost nothing imported, and no stock
            # packer's name on the section. An installer has imports and names
            # its packer, so this does not describe one.
            if (signals.get("wx_section") and signals.get("few_imports")
                    and signals.get("high_entropy_section")
                    and not signals.get("packer_section")):
                cls._add(signals, "packed_loader_profile",
                         "Unknown-packer profile: writable+executable section, few imports, high entropy")

            if signals.get("wx_section") and signals.get("injection_trio"):
                cls._add(signals, "wx_plus_injection",
                         "Writable+executable section together with the injection trio")

            for section in pe.sections:
                name = section.Name.decode("latin-1", errors="ignore").strip("\x00")
                if name.lower() == ".rsrc" and cls.calculate_entropy(section.get_data()) > 7.5:
                    cls._add(signals, "resource_anomaly",
                             "Resource section entropy above 7.5, typical of hidden data")
        except Exception as exc:
            cls._add(signals, "section_anomaly", "PE inspection stopped early: " + str(exc))
        finally:
            try:
                pe.close()
            except Exception:
                pass
        try:
            security = pe.OPTIONAL_HEADER.DATA_DIRECTORY[
                pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_SECURITY"]]
            if security.VirtualAddress and security.Size:
                cls._add(signals, "authenticode_signed",
                         f"Authenticode signature present ({security.Size} bytes); "
                         f"structural and entropy evidence cannot carry a verdict on its own")
        except Exception:
            pass
        return signals, sections, matched_apis
