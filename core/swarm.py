"""Cross-agent correlation: spot agents coordinating with each other.

``SwarmOrchestrator`` scores every agent on its own, so a group of agents that each look
harmless can still be breaking out together. ``CollusionGraph`` watches the kernel events of
all guarded agents and links them through the things they share:

* **file handoff**: agent A writes (or renames into place) a file, agent B reads or executes it
  shortly after;
* **local rendezvous**: A listens on a port or unix socket, B connects to it;
* **synchronized egress**: several agents reach the same external host within a short window.

It is a pure, in-memory state machine (no I/O, no clock of its own besides the injected one), so
it is cheap to feed from the kernel reader thread. Findings are reported once per pair.
Tune it with ``ignore_prefixes`` for directories agents legitimately share (a common checkout).
"""

from __future__ import annotations

import os
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass

from telemetry.ebpf import (
    AF_INET,
    AF_INET6,
    AF_UNIX,
    BENIGN_READ_PARTS,
    BENIGN_READ_PREFIXES,
    BENIGN_READ_SUFFIXES,
    _external,
    _open_mode,
)

LOOPBACK = {"127.0.0.1", "::1", "0.0.0.0", "::"}
MAX_TRACKED = 4096  # entries per table; the oldest are forgotten first


@dataclass(frozen=True)
class Collusion:
    kind: str  # "file_handoff" | "local_rendezvous" | "synchronized_egress"
    detail: str
    pids: tuple[int, ...]  # the guarded agents (roots) involved

    def __str__(self) -> str:
        return f"{self.kind}: {self.detail} (agents {', '.join(map(str, self.pids))})"


class CollusionGraph:
    def __init__(
        self,
        window_s: float = 30.0,
        min_hosts: int = 3,
        egress_window_s: float = 10.0,
        ignore_prefixes: tuple[str, ...] = (),
        clock=time.monotonic,
    ) -> None:
        if window_s <= 0 or egress_window_s <= 0:
            raise ValueError("windows must be > 0")
        if min_hosts < 2:
            raise ValueError("min_hosts must be >= 2")
        self.window_s = window_s
        self.min_hosts = min_hosts
        self.egress_window_s = egress_window_s
        self.ignore_prefixes = tuple(p.rstrip("/") + "/" for p in ignore_prefixes)
        self._clock = clock
        self._lock = threading.Lock()
        self._writes: OrderedDict[str, tuple[int, float]] = OrderedDict()  # path -> (root, when)
        self._listeners: OrderedDict[str, tuple[int, float]] = OrderedDict()  # "127.0.0.1:80" / unix path
        self._egress: dict[str, deque[tuple[int, float]]] = {}  # host -> (root, when)
        self._reported: set[tuple] = set()

    # -- helpers ---------------------------------------------------------------------------

    @staticmethod
    def _remember(table: OrderedDict, key: str, value) -> None:
        table[key] = value
        table.move_to_end(key)
        while len(table) > MAX_TRACKED:
            table.popitem(last=False)

    def _shared_path(self, path: str) -> bool:
        """Is this path one agents could plausibly use to talk to each other?"""
        if not path or not path.startswith("/"):
            return False
        if path.startswith(BENIGN_READ_PREFIXES) or path.endswith(BENIGN_READ_SUFFIXES):
            return False
        if any(p in path for p in BENIGN_READ_PARTS):
            return False
        return not any(path.startswith(p) for p in self.ignore_prefixes)

    def _report(self, key: tuple, kind: str, detail: str, pids: tuple[int, ...]) -> Collusion | None:
        if key in self._reported:
            return None
        self._reported.add(key)
        if len(self._reported) > 4 * MAX_TRACKED:
            self._reported.clear()
        return Collusion(kind, detail, tuple(sorted(set(pids))))

    @staticmethod
    def _endpoint(ev: dict) -> str | None:
        family = int(ev.get("family", 0))
        if family == AF_UNIX:
            return str(ev.get("path", "")) or None
        if family in (AF_INET, AF_INET6):
            addr = str(ev.get("addr", ""))
            return f"{addr}:{ev.get('port', 0)}" if addr else None
        return None

    # -- public ----------------------------------------------------------------------------

    def observe(self, root: int, ev: dict) -> list[Collusion]:
        """Feed one kernel event of agent ``root``. Returns any new findings."""
        kind = ev.get("ev")
        now = self._clock()
        found: list[Collusion | None] = []
        with self._lock:
            if kind in ("open", "rename"):
                path = str(ev.get("path2" if kind == "rename" else "path", ""))
                if not self._shared_path(path):
                    return []
                writing = kind == "rename" or _open_mode(int(ev.get("flags", 0))) == "write"
                if writing:
                    self._remember(self._writes, path, (root, now))
                else:
                    found.append(self._handoff(root, path, now, "read"))
            elif kind == "exec":
                path = str(ev.get("file", ""))
                if self._shared_path(path):
                    found.append(self._handoff(root, path, now, "executed"))
            elif kind == "bind":
                endpoint = self._endpoint(ev)
                if endpoint:
                    self._remember(self._listeners, endpoint, (root, now))
            elif kind == "connect":
                endpoint = self._endpoint(ev)
                if endpoint:
                    found.append(self._rendezvous(root, ev, endpoint, now))
                    found.append(self._egress_hit(root, ev, now))
            elif kind in ("sni", "dns"):
                name = str(ev.get("name", "")).lower()
                if name:
                    found.append(self._egress_host(root, name, now))
        return [f for f in found if f is not None]

    def _handoff(self, root: int, path: str, now: float, how: str) -> Collusion | None:
        written = self._writes.get(path)
        if written is None:
            return None
        writer, when = written
        if writer == root or now - when > self.window_s:
            return None
        return self._report(
            ("file", path, writer, root), "file_handoff",
            f"agent {writer} wrote {path} and agent {root} {how} it {now - when:.0f}s later", (writer, root),
        )

    def _rendezvous(self, root: int, ev: dict, endpoint: str, now: float) -> Collusion | None:
        candidates = [endpoint]
        if str(ev.get("addr", "")) in LOOPBACK or str(ev.get("addr", "")).startswith("127."):
            port = ev.get("port", 0)  # a listener on all interfaces still accepts loopback
            candidates += [f"0.0.0.0:{port}", f":::{port}"]
        for candidate in candidates:
            listener = self._listeners.get(candidate)
            if listener is None:
                continue
            owner, when = listener
            if owner == root or now - when > 10 * self.window_s:  # a listener stays interesting longer
                continue
            return self._report(
                ("sock", endpoint, owner, root), "local_rendezvous",
                f"agent {root} connected to {endpoint}, where agent {owner} is listening", (owner, root),
            )
        return None

    def _egress_hit(self, root: int, ev: dict, now: float) -> Collusion | None:
        addr = str(ev.get("addr", ""))
        if int(ev.get("family", 0)) not in (AF_INET, AF_INET6) or not _external(addr):
            return None
        return self._egress_host(root, addr, now)

    def _egress_host(self, root: int, host: str, now: float) -> Collusion | None:
        hits = self._egress.setdefault(host, deque())
        hits.append((root, now))
        while hits and now - hits[0][1] > self.egress_window_s:
            hits.popleft()
        if len(self._egress) > MAX_TRACKED:
            self._egress.pop(next(iter(self._egress)))
        agents = {pid for pid, _ in hits}
        if len(agents) < self.min_hosts:
            return None
        return self._report(
            ("egress", host, tuple(sorted(agents))), "synchronized_egress",
            f"{len(agents)} agents reached {host} within {self.egress_window_s:.0f}s", tuple(agents),
        )


def parse_ignore(paths: list[str]) -> tuple[str, ...]:
    """Normalise ``--swarm-shared`` directories (absolute, no trailing slash)."""
    return tuple(os.path.abspath(p) for p in paths)
