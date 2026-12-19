"""Linux capability helpers: show what this process holds, and give up what it should not keep.

The deployment splits privilege between two processes. The kernel helper (``cassandra-ebpf``) needs
CAP_BPF and CAP_PERFMON; the supervisor needs CAP_KILL and CAP_SYS_PTRACE (freeze and inspect
other users' agents) and nothing else. systemd, Docker and Kubernetes hand the *service* all four,
so each process then drops the two it does not need:

* the helper drops everything but BPF/PERFMON once its probes are attached (``ebpf/cassandra-ebpf.c``);
* the supervisor drops BPF/PERFMON right after it has started the helper (``drop_helper_caps``).

Capabilities are per *thread* on Linux, so the supervisor must call ``drop_helper_caps`` before it
starts any other thread; threads created afterwards inherit the reduced set. Nothing here ever
raises a privilege.
"""

from __future__ import annotations

import ctypes
import os
import platform
from pathlib import Path

CAP_DAC_READ_SEARCH = 2
CAP_KILL = 5
CAP_SYS_PTRACE = 19
CAP_PERFMON = 38
CAP_BPF = 39

NAMES = {
    CAP_DAC_READ_SEARCH: "CAP_DAC_READ_SEARCH",
    CAP_KILL: "CAP_KILL",
    CAP_SYS_PTRACE: "CAP_SYS_PTRACE",
    CAP_PERFMON: "CAP_PERFMON",
    CAP_BPF: "CAP_BPF",
    0: "CAP_CHOWN", 1: "CAP_DAC_OVERRIDE", 3: "CAP_FOWNER", 4: "CAP_FSETID", 6: "CAP_SETGID", 7: "CAP_SETUID",
    8: "CAP_SETPCAP", 12: "CAP_NET_ADMIN", 13: "CAP_NET_RAW", 21: "CAP_SYS_ADMIN", 24: "CAP_SYS_RESOURCE",
}

HELPER_ONLY = (CAP_BPF, CAP_PERFMON)  # the supervisor never needs these itself
SUPERVISOR_ONLY = (CAP_KILL, CAP_SYS_PTRACE)  # the helper never needs these

_SYSCALLS = {"x86_64": (125, 126), "aarch64": (90, 91)}  # capget, capset
_PR_CAP_AMBIENT, _PR_CAP_AMBIENT_LOWER, _PR_CAPBSET_DROP = 47, 3, 24
_VERSION_3 = 0x20080522


def parse_status(text: str) -> dict[str, int]:
    """CapInh/CapPrm/CapEff/CapBnd/CapAmb from the text of ``/proc/<pid>/status`` (as bit masks)."""
    out: dict[str, int] = {}
    for line in text.splitlines():
        key, _, value = line.partition(":")
        if key in ("CapInh", "CapPrm", "CapEff", "CapBnd", "CapAmb"):
            try:
                out[key] = int(value.strip(), 16)
            except ValueError:
                pass
    return out


def current(pid: int | str = "self") -> dict[str, int]:
    """Capability masks of a process, or ``{}`` if it cannot be read."""
    try:
        return parse_status(Path(f"/proc/{pid}/status").read_text())
    except OSError:
        return {}


def names(mask: int) -> list[str]:
    return [NAMES.get(i, f"CAP_{i}") for i in range(64) if mask >> i & 1]


def has_effective(cap: int, pid: int | str = "self") -> bool:
    return bool(current(pid).get("CapEff", 0) >> cap & 1)


def describe(pid: int | str = "self") -> dict[str, list[str]]:
    """Effective / permitted / ambient capability names, for logs and the daemon_start event."""
    caps = current(pid)
    return {
        "effective": names(caps.get("CapEff", 0)),
        "permitted": names(caps.get("CapPrm", 0)),
        "ambient": names(caps.get("CapAmb", 0)),
    }


class _Header(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]


class _Data(ctypes.Structure):
    _fields_ = [("effective", ctypes.c_uint32), ("permitted", ctypes.c_uint32), ("inheritable", ctypes.c_uint32)]


def drop(caps: tuple[int, ...] | list[int]) -> list[int]:
    """Remove ``caps`` from the calling thread's effective, permitted, inheritable, ambient and bounding sets.

    Returns the caps that were actually held before the call. Best effort and never raises:
    a platform without the syscalls, or a set that is already empty, is simply left alone.
    """
    if os.name != "posix" or platform.machine() not in _SYSCALLS:
        return []
    nr_get, nr_set = _SYSCALLS[platform.machine()]
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        libc.syscall.restype = ctypes.c_long
        header = _Header(_VERSION_3, 0)
        data = (_Data * 2)()
        if libc.syscall(nr_get, ctypes.byref(header), data) != 0:
            return []
        held = [c for c in caps if (data[c // 32].permitted | data[c // 32].effective) >> (c % 32) & 1]
        for cap in caps:
            libc.prctl(_PR_CAP_AMBIENT, _PR_CAP_AMBIENT_LOWER, cap, 0, 0)
        for cap in caps:
            word, bit = cap // 32, 1 << (cap % 32)
            data[word].effective &= ~bit & 0xFFFFFFFF
            data[word].permitted &= ~bit & 0xFFFFFFFF
            data[word].inheritable &= ~bit & 0xFFFFFFFF
        header = _Header(_VERSION_3, 0)
        if libc.syscall(nr_set, ctypes.byref(header), data) != 0:
            return []
        for cap in caps:  # needs CAP_SETPCAP; harmless when absent
            libc.prctl(_PR_CAPBSET_DROP, cap, 0, 0, 0)
        return held
    except (OSError, AttributeError):
        return []


def drop_helper_caps() -> list[int]:
    """Supervisor side of the split: give up CAP_BPF and CAP_PERFMON (call before starting threads)."""
    return drop(HELPER_ONLY)
