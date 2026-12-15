"""TBD PE static feature extractor.

Produces the 2381-dimension static feature layout published with the EMBER v2
dataset: byte histogram, byte/entropy histogram, string statistics, general
file info, header, section hashing, imports, exports and data directories.

The layout follows the published EMBER v2 specification. The code here is our
own; no part of the AGPL reference implementation is included. Hashing uses a
local MurmurHash3 implementation, so run-time dependencies are numpy (BSD) and
LIEF (Apache-2.0) only.
"""

import re

import numpy as np

from core.ml.murmur import murmur3_32, to_int32

try:
    import lief
except ImportError:  # pragma: no cover - reported by the caller
    lief = None

DIM = 2381


def hash_strings(n, items):
    """FeatureHasher(n, input_type='string') with alternating signs."""
    out = [0.0] * n
    for item in items:
        h = to_int32(murmur3_32(str(item).encode("utf-8")))
        out[abs(h) % n] += 1.0 if h >= 0 else -1.0
    return np.array(out, dtype=np.float32)


def hash_pairs(n, items):
    """FeatureHasher(n, input_type='pair'): hash the name, carry the value."""
    out = [0.0] * n
    for name, value in items:
        h = to_int32(murmur3_32(str(name).encode("utf-8")))
        out[abs(h) % n] += float(value) * (1.0 if h >= 0 else -1.0)
    return np.array(out, dtype=np.float32)


def _enum_name(value):
    return str(value).split(".")[-1]


class PEFeatures(object):
    dim = DIM

    def __init__(self):
        self._strings = re.compile(rb"[\x20-\x7f]{5,}")
        self._paths = re.compile(rb"c:\\", re.IGNORECASE)
        self._urls = re.compile(rb"https?://", re.IGNORECASE)
        self._registry = re.compile(rb"HKEY_")
        self._mz = re.compile(rb"MZ")

    # -- bytes -------------------------------------------------------------
    def _histogram(self, a):
        if a.size == 0:
            return np.zeros(256, dtype=np.float32)
        counts = np.bincount(a, minlength=256).astype(np.float32)
        return counts / counts.sum()

    def _byte_entropy(self, a, window=2048, step=1024):
        out = np.zeros((16, 16), dtype=np.float64)
        if a.size == 0:
            return np.zeros(256, dtype=np.float32)
        if a.size < window:
            counts = np.bincount((a >> 4).astype(np.int64), minlength=16).reshape(16, 1)
        else:
            # The window is exactly two steps wide, so a block is the sum of two
            # adjacent step-sized chunks. Doing it that way keeps the same
            # numbers as a strided view without building one: a strided window
            # over a multi-megabyte file overflows the 32-bit index space in a
            # WebAssembly build, which is where this used to fail.
            chunks = a[:(a.size // step) * step].reshape(-1, step) >> 4
            n_blocks = (a.size - window) // step + 1
            per_chunk = np.empty((16, chunks.shape[0]), dtype=np.int32)
            for value in range(16):
                per_chunk[value] = (chunks == value).sum(axis=1)
            counts = per_chunk[:, :n_blocks] + per_chunk[:, 1:n_blocks + 1]
        probs = counts.astype(np.float32) / float(window)
        with np.errstate(divide="ignore", invalid="ignore"):
            terms = np.where(counts > 0, probs * np.log2(np.where(probs > 0, probs, 1.0)), 0.0)
        entropy = -terms.sum(axis=0).astype(np.float64) * 2.0
        buckets = np.minimum((entropy * 2.0).astype(np.int64), 15)
        np.add.at(out, buckets, counts.T.astype(np.float64))
        flat = out.flatten().astype(np.float32)
        total = flat.sum()
        return flat / total if total > 0 else flat

    def _string_features(self, raw):
        found = self._strings.findall(raw)
        if found:
            lengths = [len(s) for s in found]
            avlength = sum(lengths) / len(lengths)
            shifted = np.frombuffer(b"".join(found), dtype=np.uint8).astype(np.int32) - 0x20
            raw_counts = np.bincount(shifted, minlength=96)
            total = int(raw_counts.sum())
            counts = raw_counts.astype(np.float32)
            probs = counts / total
            used = np.where(counts)[0]
            entropy = float(np.sum(-probs[used] * np.log2(probs[used])))
        else:
            avlength, counts, total, entropy = 0.0, np.zeros(96, dtype=np.float32), 0, 0.0
        divisor = float(total) if total > 0 else 1.0
        return np.hstack([
            len(found), avlength, total, counts / divisor, entropy,
            len(self._paths.findall(raw)), len(self._urls.findall(raw)),
            len(self._registry.findall(raw)), len(self._mz.findall(raw)),
        ]).astype(np.float32)

    # -- PE ----------------------------------------------------------------
    def extract(self, path, bytez=None):
        a = np.fromfile(path, dtype=np.uint8) if bytez is None else np.frombuffer(bytez, dtype=np.uint8)
        raw = a.tobytes()
        binary = None
        if lief is not None:
            try:
                binary = lief.PE.parse(path) if bytez is None else lief.PE.parse(raw)
                if binary is not None and not isinstance(binary, lief.PE.Binary):
                    binary = None
            except Exception:
                binary = None

        vector = np.hstack([
            self._histogram(a),
            self._byte_entropy(a),
            self._string_features(raw),
            self._general(raw, binary),
            self._header(binary),
            self._sections(binary),
            self._imports(binary),
            self._exports(binary),
            self._datadirs(binary),
        ]).astype(np.float32)
        if vector.shape[0] != DIM:
            raise ValueError("feature vector has %d values, expected %d" % (vector.shape[0], DIM))
        return vector

    def _general(self, raw, binary):
        if binary is None:
            return np.array([len(raw), 0, 0, 0, 0, 0, 0, 0, 0, 0], dtype=np.float32)
        has_signature = getattr(binary, "has_signatures", None)
        if has_signature is None:
            has_signature = getattr(binary, "has_signature", 0)
        return np.array([
            len(raw), binary.virtual_size, int(binary.has_debug),
            len(binary.exported_functions), len(binary.imported_functions),
            int(binary.has_relocations), int(binary.has_resources),
            int(has_signature), int(binary.has_tls), len(binary.symbols),
        ], dtype=np.float32)

    def _header(self, binary):
        if binary is None:
            # An unparseable file still contributes hashed empty values, as the
            # published layout does; only the numeric fields are zero.
            return np.hstack([
                0,
                hash_strings(10, [""]), hash_strings(10, []),
                hash_strings(10, [""]), hash_strings(10, []),
                hash_strings(10, [""]),
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ]).astype(np.float32)
        header, optional = binary.header, binary.optional_header
        return np.hstack([
            header.time_date_stamps,
            hash_strings(10, [_enum_name(header.machine)]),
            hash_strings(10, [_enum_name(c) for c in header.characteristics_list]),
            hash_strings(10, [_enum_name(optional.subsystem)]),
            hash_strings(10, [_enum_name(c) for c in optional.dll_characteristics_lists]),
            hash_strings(10, [_enum_name(optional.magic)]),
            optional.major_image_version, optional.minor_image_version,
            optional.major_linker_version, optional.minor_linker_version,
            optional.major_operating_system_version, optional.minor_operating_system_version,
            optional.major_subsystem_version, optional.minor_subsystem_version,
            optional.sizeof_code, optional.sizeof_headers, optional.sizeof_heap_commit,
        ]).astype(np.float32)

    def _entry_section(self, binary):
        # LIEF 0.12 and later resolve the entry section by RVA; the older
        # releases that produced the published EMBER vectors resolve it by file
        # offset. Match the layout the training data was built with.
        major, minor = (int(part) for part in lief.__version__.split("-")[0].split(".")[:2])
        try:
            if major > 0 or minor >= 12:
                section = binary.section_from_rva(binary.entrypoint - binary.imagebase)
            else:
                section = binary.section_from_offset(binary.entrypoint)
            if section is not None:
                return section.name
        except Exception:
            pass
        for section in binary.sections:
            # Check the flag by name rather than through LIEF's enum constant:
            # that constant moved between LIEF 0.11 and 1.0, and the name has
            # not.
            props = [_enum_name(c) for c in section.characteristics_lists]
            if "MEM_EXECUTE" in props:
                return section.name
        return ""

    def _sections(self, binary):
        if binary is None:
            return np.hstack([
                np.zeros(5, dtype=np.float32),
                hash_pairs(50, []), hash_pairs(50, []), hash_pairs(50, []),
                hash_strings(50, [""]), hash_strings(50, []),
            ]).astype(np.float32)
        entry = self._entry_section(binary)
        sections = [{
            "name": section.name,
            "size": section.size,
            "entropy": section.entropy,
            "vsize": section.virtual_size,
            "props": [_enum_name(c) for c in section.characteristics_lists],
        } for section in binary.sections]
        general = np.array([
            len(sections),
            sum(1 for s in sections if s["size"] == 0),
            sum(1 for s in sections if s["name"] == ""),
            sum(1 for s in sections if "MEM_READ" in s["props"] and "MEM_EXECUTE" in s["props"]),
            sum(1 for s in sections if "MEM_WRITE" in s["props"]),
        ], dtype=np.float32)
        props = [p for s in sections if s["name"] == entry for p in s["props"]]
        return np.hstack([
            general,
            hash_pairs(50, [(s["name"], s["size"]) for s in sections]),
            hash_pairs(50, [(s["name"], s["entropy"]) for s in sections]),
            hash_pairs(50, [(s["name"], s["vsize"]) for s in sections]),
            hash_strings(50, [entry]),
            hash_strings(50, props),
        ]).astype(np.float32)

    def _imports(self, binary):
        if binary is None:
            return np.zeros(1280, dtype=np.float32)
        imports = {}
        for library in binary.imports:
            bucket = imports.setdefault(library.name, [])
            for entry in library.entries:
                if getattr(entry, "is_ordinal", False):
                    bucket.append("ordinal" + str(entry.ordinal))
                else:
                    bucket.append((entry.name or "")[:10000])
        libraries = list({name.lower() for name in imports})
        pairs = [name.lower() + ":" + entry for name, entries in imports.items() for entry in entries]
        return np.hstack([hash_strings(256, libraries), hash_strings(1024, pairs)]).astype(np.float32)

    def _exports(self, binary):
        if binary is None:
            return np.zeros(128, dtype=np.float32)
        names = []
        for export in binary.exported_functions:
            name = export.name if hasattr(export, "name") else export
            names.append((name or "")[:10000])
        return hash_strings(128, names).astype(np.float32)

    def _datadirs(self, binary):
        out = np.zeros(30, dtype=np.float32)
        if binary is None:
            return out
        for index, directory in enumerate(binary.data_directories):
            if index >= 15:
                break
            out[2 * index] = directory.size
            out[2 * index + 1] = directory.rva
        return out
