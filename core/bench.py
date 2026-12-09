"""Numbers behind the word "light".

A claim that the tool is light is worth exactly as much as the last time
somebody measured it. This measures the same things on any host and can be
gated in CI, so a change that doubles idle cost fails the build instead of
being noticed a year later.
"""

import os
import tempfile
import time
from pathlib import Path

THRESHOLDS = {
    "rss_mb": 64.0,
    "idle_cpu_pct": 1.0,
    "scan_mb_s": 30.0,
    "inspect_ms": 1000.0,
    # MB/s rewards big files and hides per-file cost; a user with a folder of
    # small files feels this one. Measured on this host before the gate was
    # set, with headroom.
    "files_per_s": 100.0,
}


def rss_mb() -> float:
    try:
        with open("/proc/self/status", "r", encoding="utf-8") as handle:
            for line in handle:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) / 1024.0
    except OSError:
        pass
    try:
        import psutil

        return psutil.Process().memory_info().rss / (1024 * 1024)
    except Exception:
        return 0.0


def idle_cpu_pct(seconds: float = 5.0) -> float:
    """CPU time this process used while it had nothing to do."""
    start_cpu = time.process_time()
    start = time.monotonic()
    time.sleep(max(0.5, seconds))
    elapsed = time.monotonic() - start
    used = time.process_time() - start_cpu
    return (used / elapsed * 100.0) if elapsed else 0.0


def scan_throughput_mb_s(megabytes: int = 8) -> float:
    from core.heuristic_scanner import HeuristicScanner

    size = megabytes * 1024 * 1024
    block = bytes(range(256)) * (size // 256)
    data = b"MZ" + block[: size - 2]
    start = time.monotonic()
    HeuristicScanner.scan_bytes(data, "bench.bin", "Normal")
    elapsed = time.monotonic() - start
    return (size / (1024 * 1024)) / elapsed if elapsed else 0.0


def scan_files_per_s(count: int = 200, kilobytes: int = 8) -> float:
    """Files per second on a folder of small files, the way a user scans one."""
    import tempfile
    from core.heuristic_scanner import HeuristicScanner

    body = bytes(range(256)) * (kilobytes * 1024 // 256)
    with tempfile.TemporaryDirectory() as folder:
        paths = []
        for index in range(count):
            path = os.path.join(folder, f"file{index:03d}.bin")
            with open(path, "wb") as handle:
                handle.write(b"MZ" + body)
            paths.append(path)
        start = time.monotonic()
        for path in paths:
            HeuristicScanner.scan_file(path, "Normal")
        elapsed = time.monotonic() - start
    return count / elapsed if elapsed else 0.0


def inspect_latency_ms(iterations: int = 10) -> float:
    """How long one file takes through the guard's inspection path."""
    from core.heuristic_scanner import HeuristicScanner

    handle = tempfile.NamedTemporaryFile(suffix=".bin", delete=False)
    try:
        handle.write(b"MZ" + bytes(range(256)) * 64)
        handle.close()
        start = time.monotonic()
        for _ in range(iterations):
            HeuristicScanner.scan_file(handle.name, "Normal")
        elapsed = time.monotonic() - start
    finally:
        Path(handle.name).unlink(missing_ok=True)
    return (elapsed / iterations) * 1000.0


def run(seconds: float = 5.0, megabytes: int = 8) -> dict:
    metrics = {
        "rss_mb": round(rss_mb(), 2),
        "idle_cpu_pct": round(idle_cpu_pct(seconds), 3),
        "scan_mb_s": round(scan_throughput_mb_s(megabytes), 2),
        "inspect_ms": round(inspect_latency_ms(), 2),
        "files_per_s": round(scan_files_per_s(), 2),
        "cpu_count": os.cpu_count() or 1,
    }
    failures = []
    if metrics["rss_mb"] > THRESHOLDS["rss_mb"]:
        failures.append(f"RSS {metrics['rss_mb']} MB is over {THRESHOLDS['rss_mb']} MB")
    if metrics["idle_cpu_pct"] > THRESHOLDS["idle_cpu_pct"]:
        failures.append(f"idle CPU {metrics['idle_cpu_pct']}% is over "
                        f"{THRESHOLDS['idle_cpu_pct']}%")
    if metrics["scan_mb_s"] < THRESHOLDS["scan_mb_s"]:
        failures.append(f"scan {metrics['scan_mb_s']} MB/s is under "
                        f"{THRESHOLDS['scan_mb_s']} MB/s")
    if metrics["files_per_s"] < THRESHOLDS["files_per_s"]:
        failures.append(f"{metrics['files_per_s']} files/s is under "
                        f"{THRESHOLDS['files_per_s']} files/s")
    if metrics["inspect_ms"] > THRESHOLDS["inspect_ms"]:
        failures.append(f"one file takes {metrics['inspect_ms']} ms, over "
                        f"{THRESHOLDS['inspect_ms']} ms")
    metrics["thresholds"] = dict(THRESHOLDS)
    metrics["ok"] = not failures
    metrics["failures"] = failures
    return metrics
