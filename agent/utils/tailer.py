"""
utils/tailer.py — follow a growing text file cheaply (v8.9).

The APM collectors tailed logs with `tell()` + `readline()` per line on a text
file object; in CPython `TextIOWrapper.tell()` is an expensive reconstruction
of the decoder state, so a busy nginx access log (20 lines/s and more) cost far
more than the parsing itself. `Tailer` reads the file in binary, in chunks,
splits on newlines, keeps an incomplete last line for the next call and
decodes once. Rotation (new inode / truncation) reopens the file from the
start; the first open starts at the end (tail -F semantics).

  t = Tailer(path)
  lines = t.read()          # new complete lines (str, without the newline)
  t.error                   # None | "missing" | "permission" | text
"""
from __future__ import annotations

import os
from typing import List, Optional

CHUNK = 256 * 1024


class Tailer:
    def __init__(self, path: str, start_at_end: bool = True):
        self.path = path
        self.fd: Optional[int] = None
        self.ino: Optional[int] = None
        self.pos = 0
        self.started = not start_at_end
        self.error: Optional[str] = None
        self._rest = b""

    def _open(self, st) -> bool:
        self.close()
        try:
            self.fd = os.open(self.path, os.O_RDONLY | getattr(os, "O_BINARY", 0))
        except PermissionError:
            self.error = "permission"
            return False
        except OSError as e:
            self.error = str(e)[:120]
            return False
        self.ino = st.st_ino
        self.pos = st.st_size if not self.started else 0
        self.started = True
        self._rest = b""
        return True

    def read(self, max_bytes: int = 8 * 1024 * 1024) -> List[str]:
        try:
            st = os.stat(self.path)
        except FileNotFoundError:
            self.error = "missing"
            return []
        except PermissionError:
            self.error = "permission"
            return []
        if self.fd is None or st.st_ino != self.ino or st.st_size < self.pos:
            if not self._open(st):
                return []
        self.error = None
        if st.st_size <= self.pos:
            return []
        out: List[str] = []
        total = 0
        while total < max_bytes:
            try:
                chunk = os.pread(self.fd, CHUNK, self.pos) if hasattr(os, "pread") else self._read_at(self.pos)
            except OSError as e:
                self.error = str(e)[:120]
                break
            if not chunk:
                break
            self.pos += len(chunk)
            total += len(chunk)
            data = self._rest + chunk
            nl = data.rfind(b"\n")
            if nl < 0:
                self._rest = data
                continue
            lines, self._rest = data[:nl], data[nl + 1:]
            out.extend(lines.decode("utf-8", errors="replace").split("\n"))
            if len(chunk) < CHUNK:
                break
        return [ln.rstrip("\r") for ln in out]

    def _read_at(self, pos: int) -> bytes:                     # Windows: no pread
        os.lseek(self.fd, pos, os.SEEK_SET)
        return os.read(self.fd, CHUNK)

    def tell(self) -> int:
        return self.pos

    def close(self) -> None:
        if self.fd is not None:
            try:
                os.close(self.fd)
            except OSError:
                pass
        self.fd = None


__all__ = ["Tailer"]
