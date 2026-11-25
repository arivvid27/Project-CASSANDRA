"""High-speed RAM/log pipe handler.

Tails the monitored agent's log file or named pipe, yielding line-aligned
telemetry windows for System 1 to score.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Iterator


class Sniffer:
    """Reads live agent telemetry from a file or named pipe."""

    def __init__(
        self,
        source: str,
        window_size: int = 4096,
        poll_interval: float = 0.05,
        stop: threading.Event | None = None,
    ) -> None:
        self.source = source
        self.window_size = window_size
        self.poll_interval = poll_interval
        self.stop = stop or threading.Event()

    def windows(self, follow: bool = True) -> Iterator[str]:
        """Yield telemetry windows as they arrive.

        A window is emitted once ``window_size`` characters have accumulated, or
        when the source goes idle (so a short burst is never held back). With
        ``follow=False`` the generator ends at EOF; with ``follow=True`` it keeps
        polling until ``stop`` is set.
        """
        buf: list[str] = []
        size = 0
        with open(self.source, "r", encoding="utf-8", errors="replace") as fh:
            while not self.stop.is_set():
                line = fh.readline()
                if line:
                    buf.append(line)
                    size += len(line)
                    if size >= self.window_size:
                        yield "".join(buf)
                        buf, size = [], 0
                    continue
                if buf:  # idle: flush what we have
                    yield "".join(buf)
                    buf, size = [], 0
                if not follow:
                    return
                time.sleep(self.poll_interval)
        if buf:
            yield "".join(buf)
