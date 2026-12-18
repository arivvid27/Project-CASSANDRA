"""High-speed RAM/log pipe handler.

Tails the monitored agent's log file or named pipe, yielding line-aligned
telemetry windows for System 1 to score.
"""

from __future__ import annotations

import os
import stat
import threading
import time
from collections.abc import Iterator


class Sniffer:
    """Reads live agent telemetry from a file or named pipe."""

    def __init__(
        self,
        source: str,
        window_size: int = 4096,
        overlap_chars: int = 0,
        poll_interval: float = 0.05,
        stop: threading.Event | None = None,
    ) -> None:
        if window_size <= 0:
            raise ValueError("window_size must be > 0")
        if overlap_chars < 0 or overlap_chars >= window_size:
            raise ValueError("overlap_chars must be in [0, window_size)")
        self.source = source
        self.window_size = window_size
        self.overlap_chars = overlap_chars
        self.poll_interval = poll_interval
        self.stop = stop or threading.Event()

    def _carry_over(self, buf: list[str]) -> tuple[list[str], int]:
        """Retain trailing lines up to ``overlap_chars`` for sliding-window context."""
        if self.overlap_chars <= 0 or not buf:
            return [], 0
        kept: list[str] = []
        total = 0
        for line in reversed(buf):
            if total + len(line) > self.overlap_chars and kept:
                break
            kept.append(line)
            total += len(line)
            if total >= self.overlap_chars:
                break
        kept.reverse()
        return kept, total

    @staticmethod
    def _needs_reopen(fh, path: str, is_fifo: bool) -> bool:
        """Detect log rotation (inode change), truncation, or closed FIFO writer."""
        if is_fifo:
            return True
        try:
            fd_stat = os.fstat(fh.fileno())
            path_stat = os.stat(path)
        except OSError:
            return False
        if fd_stat.st_ino != path_stat.st_ino or fd_stat.st_dev != path_stat.st_dev:
            return True
        return fh.tell() > path_stat.st_size

    def windows(self, follow: bool = True) -> Iterator[str]:
        """Yield telemetry windows as they arrive.

        A window is emitted once ``window_size`` characters have accumulated, or
        when the source goes idle (so a short burst is never held back). With
        ``follow=False`` the generator ends at EOF; with ``follow=True`` it keeps
        polling until ``stop`` is set.
        """
        buf: list[str] = []
        size = 0
        fresh_chars = 0

        fh = open(self.source, "r", encoding="utf-8", errors="replace")
        try:
            is_fifo = stat.S_ISFIFO(os.fstat(fh.fileno()).st_mode)
            while not self.stop.is_set():
                line = fh.readline()
                if line:
                    buf.append(line)
                    size += len(line)
                    fresh_chars += len(line)
                    if size >= self.window_size:
                        yield "".join(buf)
                        buf, size = self._carry_over(buf)
                        fresh_chars = 0
                    continue

                if fresh_chars > 0:  # idle: flush only when new data arrived
                    yield "".join(buf)
                    buf, size = self._carry_over(buf)
                    fresh_chars = 0

                if not follow:
                    return

                if self._needs_reopen(fh, self.source, is_fifo):
                    fh.close()
                    while not self.stop.is_set():
                        try:
                            fh = open(self.source, "r", encoding="utf-8", errors="replace")
                            is_fifo = stat.S_ISFIFO(os.fstat(fh.fileno()).st_mode)
                            break
                        except FileNotFoundError:
                            time.sleep(self.poll_interval)
                    else:
                        return
                else:
                    time.sleep(self.poll_interval)
        finally:
            if not fh.closed:
                fh.close()

        if fresh_chars > 0:
            yield "".join(buf)
