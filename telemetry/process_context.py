"""What an event needs to be read on its own: which program, started by whom, in which container.

The kernel gives each event the process's ids, capabilities and namespaces. This cache adds the
program and its arguments (from exec events, or /proc for processes that started before we did), the
chain of parents, and the container and pod the process runs in (from its cgroup path). It never
talks to a cluster API: a container id and a pod uid are read from what the kernel already says.
"""
from __future__ import annotations

import os
import re
import threading
from collections import OrderedDict

MAX_ENTRIES = 8192
MAX_ANCESTORS = 8
_CONTAINER = re.compile(r"(?:docker|cri-containerd|crio|libpod|containerd)[-:/]([0-9a-f]{12,64})")
_BARE_ID = re.compile(r"/([0-9a-f]{64})(?:\.scope)?(?:/|$)")
_POD = re.compile(r"pod([0-9a-f]{8}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{4}[-_][0-9a-f]{12})")


def parse_cgroup(text: str) -> dict:
    """Container id and Kubernetes pod uid from the text of /proc/<pid>/cgroup, when they are there."""
    out: dict[str, str] = {}
    for line in text.splitlines():
        path = line.split(":", 2)[-1]
        m = _CONTAINER.search(path) or _BARE_ID.search(path)
        if m and "container" not in out:
            out["container"] = m.group(1)[:64]
        p = _POD.search(path)
        if p and "pod_uid" not in out:
            out["pod_uid"] = p.group(1).replace("_", "-")
    return out


class ProcessCache:
    def __init__(self, proc: str = "/proc") -> None:
        self._proc = proc
        self._lock = threading.Lock()
        self._by_pid: OrderedDict[int, dict] = OrderedDict()

    def observe(self, ev: dict) -> None:
        """Learn from an exec or exit event as it passes."""
        kind, pid = ev.get("ev"), ev.get("pid")
        if not isinstance(pid, int):
            return
        with self._lock:
            if kind == "exec":
                prev = self._by_pid.pop(pid, {})
                entry = {
                    "binary": str(ev.get("file", "")), "arguments": [str(a) for a in ev.get("argv", [])][:32],
                    "ppid": ev.get("ppid") if isinstance(ev.get("ppid"), int) else prev.get("ppid"),
                }
                for k in ("container", "pod_uid"):
                    if k in prev:
                        entry[k] = prev[k]
                self._by_pid[pid] = entry
                while len(self._by_pid) > MAX_ENTRIES:
                    self._by_pid.popitem(last=False)
            elif kind == "exit":
                self._by_pid.pop(pid, None)

    def _read(self, pid: int) -> dict:
        entry: dict = {}
        try:
            with open(f"{self._proc}/{pid}/cmdline", "rb") as fh:
                argv = [a.decode("utf-8", "replace") for a in fh.read().split(b"\0") if a]
            entry["arguments"] = argv[:32]
            entry["binary"] = os.readlink(f"{self._proc}/{pid}/exe")
        except OSError:
            pass
        try:
            with open(f"{self._proc}/{pid}/stat") as fh:
                entry["ppid"] = int(fh.read().rsplit(")", 1)[1].split()[1])
        except (OSError, ValueError, IndexError):
            pass
        try:
            with open(f"{self._proc}/{pid}/cgroup") as fh:
                entry.update(parse_cgroup(fh.read()))
        except OSError:
            pass
        return entry

    def lookup(self, pid: int, read_proc: bool = True) -> dict:
        with self._lock:
            entry = self._by_pid.get(pid)
        if entry is not None and "container" in entry or entry is not None and not read_proc:
            return entry or {}
        found = self._read(pid) if read_proc else {}
        if entry:
            found = {**found, **{k: v for k, v in entry.items() if v not in (None, "", [])}}
        if found:
            with self._lock:
                self._by_pid[pid] = found
                while len(self._by_pid) > MAX_ENTRIES:
                    self._by_pid.popitem(last=False)
        return found

    def snapshot(self, pid: int) -> None:
        """Remember a process and everything below it now, while it can still be read: the one that is
        killed by its first event is gone from /proc before that event reaches us."""
        try:
            import psutil

            procs = [psutil.Process(pid), *psutil.Process(pid).children(recursive=True)]
        except Exception:  # noqa: BLE001 - psutil.Error, or the process is already gone
            return
        for p in procs:
            self.lookup(p.pid)

    def context(self, pid: int, ppid: int | None = None, root: int | None = None) -> dict:
        """Program, arguments, ancestors and container of ``pid``; empty fields are left out."""
        me = dict(self.lookup(pid))
        if not me.get("binary") and root and root != pid:
            # a forked child that has not exec'd yet runs its parent's program
            inherited = self.lookup(root, read_proc=False)
            me.update({k: inherited[k] for k in ("binary", "arguments", "container", "pod_uid") if k in inherited})
        if ppid and not me.get("ppid"):
            me["ppid"] = ppid
        out = {k: me[k] for k in ("binary", "arguments", "container", "pod_uid") if me.get(k)}
        ancestors, seen, cur = [], {pid}, me.get("ppid")
        while isinstance(cur, int) and cur > 0 and cur not in seen and len(ancestors) < MAX_ANCESTORS:
            seen.add(cur)
            parent = self.lookup(cur)
            if not parent:
                break
            ancestors.append({"pid": cur, "binary": parent.get("binary", "")})
            if not out.get("container") and parent.get("container"):
                out["container"] = parent["container"]
            cur = parent.get("ppid")
        if ancestors:
            out["ancestors"] = ancestors
        return out
