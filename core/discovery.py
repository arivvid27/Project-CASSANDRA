"""Find agents to guard without being given a PID: the daemon-mode scanner.

``Discovery.scan()`` looks at the running processes and reports which *new* ones match what the
operator asked to watch, and which previously guarded ones are gone. It never signals anything.

A process matches when its full command line matches a ``--match-cmd`` regular expression, or its
cgroup path starts with a ``--watch-cgroup`` prefix, and does not match ``--exclude-cmd``.

Guarding units:

* a command match is one agent per process; its children are followed by the kernel probes and by
  the freeze, so a child of a guarded process is never guarded separately;
* a cgroup match is one agent per cgroup (a container or service): the guarded root is the oldest
  process in it, and the cgroup directory is handed to the kernel helper so every process in the
  container is attributed to that one agent, even ones that daemonised.

CASSANDRA never guards itself: its own process, its ancestors, its descendants (the helper, sudo)
and kernel threads are always skipped.
"""

from __future__ import annotations

import logging
import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, Iterable

import psutil

log = logging.getLogger("cassandra.discovery")

CGROUP_ROOT = Path("/sys/fs/cgroup")


@dataclass(frozen=True)
class Target:
    pid: int
    create_time: float
    cmdline: str
    cgroup: str | None  # normalised cgroup v2 path ("/system.slice/x.service"), None if unknown
    unit: str  # what is guarded as one agent: the cgroup path, or "pid:<pid>"
    by: str  # "cmd" or "cgroup"

    @property
    def cgroup_dir(self) -> str | None:
        """Directory to give the kernel helper, or None if the path cannot be resolved here."""
        if self.by != "cgroup" or not self.cgroup or self.cgroup.startswith("/.."):
            return None
        path = CGROUP_ROOT / self.cgroup.lstrip("/")
        return str(path) if path.is_dir() else None

    @property
    def label(self) -> str:
        return self.cmdline[:120] or f"pid {self.pid}"


@dataclass(frozen=True)
class Gone:
    pid: int
    unit: str


def normalise_cgroup(path: str) -> str:
    """``/a/./b/`` -> ``/a/b`` (a leading ``/..`` is kept: it means "outside my cgroup namespace")."""
    out: list[str] = []
    for part in path.split("/"):
        if part in ("", "."):
            continue
        out.append(part)
    return "/" + "/".join(out)


def read_cgroup(pid: int, proc: Path = Path("/proc")) -> str | None:
    """The cgroup v2 path of ``pid`` (the ``0::`` line), or None (cgroup v1, or the process is gone)."""
    try:
        for line in (proc / str(pid) / "cgroup").read_text().splitlines():
            if line.startswith("0::"):
                return normalise_cgroup(line[3:])
    except OSError:
        return None
    return None


def _snapshot() -> list[dict]:
    rows = []
    for p in psutil.process_iter(["pid", "ppid", "cmdline", "create_time"]):
        info = p.info
        if info.get("cmdline"):  # empty cmdline = kernel thread or a zombie
            rows.append(info)
    return rows


class Discovery:
    def __init__(
        self,
        cmd_patterns: Iterable[str] = (),
        cgroup_prefixes: Iterable[str] = (),
        exclude_patterns: Iterable[str] = (),
        list_processes: Callable[[], list[dict]] = _snapshot,
        cgroup_of: Callable[[int], str | None] = read_cgroup,
        skip_pids: Callable[[], set[int]] | None = None,
    ) -> None:
        try:
            self.cmd = [re.compile(p) for p in cmd_patterns]
            self.exclude = [re.compile(p) for p in exclude_patterns]
        except re.error as exc:
            raise ValueError(f"bad regular expression: {exc}") from exc
        self.prefixes = [normalise_cgroup(p) for p in cgroup_prefixes]
        if not self.cmd and not self.prefixes:
            raise ValueError("auto-discovery needs --match-cmd or --watch-cgroup (guarding every process is never what you want)")
        self._list = list_processes
        self._cgroup_of = cgroup_of
        self._skip = skip_pids or (lambda: set())
        self._guarded: dict[str, tuple[int, float]] = {}  # unit -> (root pid, create_time)
        self._pids: dict[int, str] = {}  # pid -> unit

    @property
    def guarded(self) -> dict[int, str]:
        return dict(self._pids)

    def forget(self, pid: int) -> None:
        unit = self._pids.pop(pid, None)
        if unit is not None:
            self._guarded.pop(unit, None)

    def _own_family(self, rows: list[dict]) -> set[int]:
        """This process, its ancestors and every descendant (helper, sudo...) are never targets."""
        me = os.getpid()
        parent = {r["pid"]: r.get("ppid") for r in rows}
        family = {me, *self._skip()}
        pid = me
        while parent.get(pid) not in (None, 0, pid):
            pid = parent[pid]
            family.add(pid)
        family |= {r["pid"] for r in rows if self._descends_from(r["pid"], me, parent)}
        return family

    @staticmethod
    def _descends_from(pid: int, ancestor: int, parent: dict) -> bool:
        seen = 0
        while pid and seen < 64:
            if pid == ancestor:
                return True
            pid = parent.get(pid) or 0
            seen += 1
        return False

    def _matches(self, cmdline: str, cgroup: str | None) -> str | None:
        if any(x.search(cmdline) for x in self.exclude):
            return None
        if cgroup is not None and any(cgroup.startswith(p) for p in self.prefixes):
            return "cgroup"
        if any(x.search(cmdline) for x in self.cmd):
            return "cmd"
        return None

    def scan(self) -> tuple[list[Target], list[Gone]]:
        rows = self._list()
        alive = {r["pid"]: r for r in rows}
        gone: list[Gone] = []
        for pid, unit in list(self._pids.items()):
            row = alive.get(pid)
            if row is None or abs(row.get("create_time", 0) - self._guarded[unit][1]) > 1e-3:
                gone.append(Gone(pid, unit))
                self.forget(pid)
        family = self._own_family(rows)
        guarded_pids = set(self._pids)
        parent = {r["pid"]: r.get("ppid") for r in rows}

        candidates: dict[str, list[Target]] = {}
        for r in rows:
            pid = r["pid"]
            if pid in family or pid in guarded_pids or pid == 1 or not r.get("cmdline"):
                continue
            cmdline = " ".join(r["cmdline"])
            cg = self._cgroup_of(pid) if self.prefixes else None
            how = self._matches(cmdline, cg)
            if how is None:
                continue
            unit = cg if how == "cgroup" and cg else f"pid:{pid}"
            if unit in self._guarded:
                continue
            candidates.setdefault(unit, []).append(Target(pid, r.get("create_time", 0.0), cmdline, cg, unit, how))

        cand_pids = {ts[0].pid for u, ts in candidates.items() if u.startswith("pid:")}
        new: list[Target] = []
        for unit, targets in candidates.items():
            if unit.startswith("pid:"):
                t = targets[0]
                # a child of a guarded (or also matching) process is followed with it, never guarded twice
                chain, p = set(), parent.get(t.pid)
                while p and p not in chain:
                    chain.add(p)
                    p = parent.get(p)
                if chain & (guarded_pids | cand_pids):
                    continue
            else:
                t = min(targets, key=lambda x: (x.create_time, x.pid))  # the oldest process is the container's init
            self._guarded[unit] = (t.pid, t.create_time)
            self._pids[t.pid] = unit
            new.append(t)
        return new, gone
