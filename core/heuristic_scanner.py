"""Static analysis of a single file, with no network and no execution.

Two entry points share one implementation: scan_file() for a path, and
scan_bytes() for callers that already hold the bytes (the live file guard, so
a watched file is read once instead of twice).

pefile is imported lazily. Without it, non-PE heuristics still run, which is
what keeps the tool usable on a minimal server install.
"""

import hashlib
import math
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

PACKER_SECTIONS = ("upx", "aspack", "mpress", "themida", "vmp", "enigma")

THRESHOLDS = {
    "Normal": (60, 30),
    "High": (50, 25),
    "Strict": (40, 20),
}


class HeuristicScanner:
    """Entropy, PE structure, import table and string heuristics."""

    @staticmethod
    def calculate_entropy(data: bytes) -> float:
        if not data:
            return 0.0
        if tbd_core is not None:
            try:
                return float(tbd_core.entropy(data))
            except Exception:
                pass
        counts = {}
        for byte in data:
            counts[byte] = counts.get(byte, 0) + 1
        total = len(data)
        entropy = 0.0
        for count in counts.values():
            probability = count / total
            entropy -= probability * math.log2(probability)
        return entropy

    @classmethod
    def scan_file(cls, filepath: str, sensitivity: str = "Normal") -> dict:
        path = Path(filepath)
        if not path.is_file():
            return {"error": "Target file does not exist or is not readable."}
        try:
            data = path.read_bytes()
        except Exception as exc:
            return {"error": "Failed to read file: " + str(exc)}
        return cls.scan_bytes(data, path.name, sensitivity, str(path.resolve()))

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
                return native
            except Exception:
                pass

        risk = 0
        findings = []
        sections = []
        matched_apis = []
        overall_entropy = cls.calculate_entropy(data)
        is_pe = data[:2] == b"MZ"

        if is_pe:
            risk, findings, sections, matched_apis = cls._inspect_pe(data)

        lower = data.lower()
        for phrase in RANSOM_STRINGS:
            if phrase in lower:
                risk += 50
                findings.append(
                    "Ransom note phrase: " + phrase.decode("latin-1")
                )
        for flag in SCRIPT_FLAGS:
            if flag in lower:
                risk += 25
                findings.append(
                    "Script invocation pattern: " + flag.decode("latin-1")
                )
        if overall_entropy > 7.4 and not is_pe:
            risk += 35
            findings.append(
                f"High overall entropy ({overall_entropy:.2f} of 8.0) on a non-PE file"
            )

        risk = min(risk, 100)
        malicious_at, suspicious_at = THRESHOLDS.get(sensitivity, THRESHOLDS["Normal"])
        if risk >= malicious_at:
            verdict = "MALICIOUS"
        elif risk >= suspicious_at:
            verdict = "SUSPICIOUS"
        else:
            verdict = "CLEAN"

        return {
            "filename": filename,
            "filepath": filepath,
            "filesize_bytes": size,
            "sha256": sha256,
            "md5": hashlib.md5(data).hexdigest(),
            "overall_entropy": round(overall_entropy, 2),
            "is_pe": is_pe,
            "pe_sections": sections,
            "matched_apis": matched_apis,
            "risk_score": risk,
            "verdict": verdict,
            "findings": findings,
        }

    @classmethod
    def _inspect_pe(cls, data: bytes):
        risk = 0
        findings = []
        sections = []
        matched_apis = []
        try:
            import pefile
        except ImportError:
            findings.append("PE structure not parsed: the pefile module is not installed")
            return 0, findings, sections, matched_apis

        try:
            pe = pefile.PE(data=data, fast_load=True)
        except Exception:
            findings.append("Malformed PE header")
            return 10, findings, sections, matched_apis

        try:
            for section in pe.sections:
                name = section.Name.decode("latin-1", errors="ignore").strip("\x00")
                entropy = section.get_entropy()
                sections.append({
                    "name": name,
                    "entropy": round(entropy, 2),
                    "size": section.SizeOfRawData,
                })
                if entropy > 7.2:
                    risk += 35
                    findings.append(
                        f"High entropy section '{name}' ({entropy:.2f} of 8.0), typical of packed code"
                    )
                if any(packer in name.lower() for packer in PACKER_SECTIONS):
                    risk += 25
                    findings.append("Known packer section: " + name)

            try:
                pe.parse_data_directories()
            except Exception:
                pass
            if hasattr(pe, "DIRECTORY_ENTRY_IMPORT"):
                for entry in pe.DIRECTORY_ENTRY_IMPORT:
                    for imported in entry.imports:
                        if not imported.name:
                            continue
                        api = imported.name.decode("latin-1", errors="ignore")
                        for category, names in SUSPICIOUS_APIS.items():
                            if api in names:
                                matched_apis.append(f"{api} [{category}]")
                                risk += 15
        except Exception as exc:
            findings.append("PE inspection stopped early: " + str(exc))
        finally:
            try:
                pe.close()
            except Exception:
                pass
        return min(risk, 100), findings, sections, matched_apis
