"""A log file that stops growing.

`tbd run` on a server can stay up for months. Appending to one file forever
eventually fills the disk, and a security tool that fills the disk has caused
the outage it was meant to prevent. This keeps a fixed number of files and
throws away the oldest.
"""

import os
from pathlib import Path


class RotatingLog:
    def __init__(self, path, max_bytes: int = 5_000_000, backups: int = 3):
        self.path = Path(path)
        self.max_bytes = max(64, int(max_bytes))
        self.backups = max(1, int(backups))
        self._handle = None
        self._size = 0

    def _open(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = open(self.path, "a", encoding="utf-8", buffering=1)
        try:
            self._size = self.path.stat().st_size
        except OSError:
            self._size = 0

    def write(self, line: str):
        if self._handle is None:
            self._open()
        if not line.endswith("\n"):
            line += "\n"
        self._handle.write(line)
        self._size += len(line.encode("utf-8", "replace"))
        if self._size >= self.max_bytes:
            self.rotate()

    def rotate(self):
        if self._handle is not None:
            self._handle.close()
            self._handle = None
        for index in range(self.backups - 1, 0, -1):
            source = self.path.with_name(f"{self.path.name}.{index}")
            target = self.path.with_name(f"{self.path.name}.{index + 1}")
            if source.exists():
                os.replace(source, target)
        if self.path.exists():
            os.replace(self.path, self.path.with_name(f"{self.path.name}.1"))
        self._size = 0
        self._open()

    def close(self):
        if self._handle is not None:
            self._handle.close()
            self._handle = None
