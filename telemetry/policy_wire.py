"""Binary layout of a policy hook, mirroring ``ebpf/cassandra_policy.h``.

The supervisor compiles a Tetragon TracingPolicy into ``struct pol_hook`` and sends it to the kernel helper
as hex. The offsets are derived from the field list below with C's natural alignment rules; the helper's
``layout`` command prints the real ones and ``tests/test_policy_wire.py`` compares them, so a change to the
header that is not mirrored here fails a test instead of corrupting a hook.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass, field

POL_MAX_ARGS = 5
POL_MAX_SEL = 4
POL_MAX_MATCH = 4
POL_MAX_VALS = 16
POL_STR_LEN = 96
POL_ARG_STR = 256
POL_MAX_BIN = 4
POL_MAX_NS = 4
POL_MAX_NSVALS = 4
POL_MAX_PIDS = 8
POL_RET = 6

# enum pol_arg_type
PA_NOP, PA_INT, PA_UINT, PA_STRING, PA_FD, PA_FILE, PA_PATH, PA_SOCK, PA_SOCKADDR, PA_CHARBUF, PA_FILENAME, PA_BPRM = range(12)
TEXT_TYPES = {PA_STRING, PA_FD, PA_FILE, PA_PATH, PA_CHARBUF, PA_FILENAME, PA_BPRM}

# enum pol_op
(OP_NONE, OP_EQ, OP_PREFIX, OP_POSTFIX, OP_MASK, OP_GT, OP_LT, OP_SADDR, OP_DADDR, OP_SPORT, OP_DPORT,
 OP_SPORTPRIV, OP_DPORTPRIV, OP_PROTOCOL, OP_FAMILY, OP_STATE) = range(16)

ACT_SIGKILL, ACT_SIGNAL, ACT_OVERRIDE, ACT_NOPOST = 0x1, 0x2, 0x4, 0x8
PM_KPROBE, PM_KRETPROBE, PM_FMOD = 0, 1, 2
PF_SYSCALL, PF_NODE, PF_HAS_BIN = 0x1, 0x2, 0x4
NS_NAMES = ("uts", "ipc", "mnt", "pid", "net", "cgroup", "user", "time")


@dataclass
class Layout:
    """C struct layout from (name, size, align) fields."""

    fields: list[tuple[str, int, int]]
    offsets: dict[str, int] = field(default_factory=dict)
    size: int = 0
    align: int = 1

    def __post_init__(self) -> None:
        off = 0
        for name, size, align in self.fields:
            off = (off + align - 1) // align * align
            self.offsets[name] = off
            off += size
            self.align = max(self.align, align)
        self.size = (off + self.align - 1) // self.align * self.align


MATCH = Layout([
    ("arg", 1, 1), ("op", 1, 1), ("neg", 1, 1), ("nvals", 1, 1),
    ("vlen", POL_MAX_VALS, 1),
    ("v", max(8 * POL_MAX_VALS, 16 * POL_MAX_VALS, POL_STR_LEN * POL_MAX_VALS), 8),
])
NS_MATCH = Layout([("type", 1, 1), ("neg", 1, 1), ("nvals", 1, 1), ("pad", 1, 1), ("val", 4 * POL_MAX_NSVALS, 4)])
SEL = Layout([
    ("npids", 1, 1), ("pid_neg", 1, 1), ("pid_follow", 1, 1), ("nns", 1, 1),
    ("pids", 4 * POL_MAX_PIDS, 4),
    ("follow_bit", 8, 8),
    ("ns", NS_MATCH.size * POL_MAX_NS, 4),
    ("has_caps", 1, 1), ("caps_neg", 1, 1), ("caps_set", 1, 1), ("nbins", 1, 1),
    ("caps_mask", 8, 8),
    ("bin_op", 1, 1), ("bin_neg", 1, 1), ("nmatch", 1, 1), ("pad0", 1, 1),
    ("bin_len", POL_MAX_BIN, 1),
    ("bin", POL_STR_LEN * POL_MAX_BIN, 1),
    ("match", MATCH.size * POL_MAX_MATCH, 8),
    ("actions", 4, 4), ("signal", 4, 4), ("override_err", 4, 4), ("rate_sec", 4, 4),
])
HOOK = Layout([
    ("hook_id", 4, 4), ("mode", 1, 1), ("flags", 1, 1), ("nargs", 1, 1), ("nsel", 1, 1), ("raw_args", 1, 1),
    ("pad", 3, 1),
    ("args", 4 * POL_MAX_ARGS, 1),
    ("sel", SEL.size * POL_MAX_SEL, 8),
])


@dataclass
class ArgCfg:
    type: int
    idx: int
    size: int = 8
    size_idx: int = 0xFF


@dataclass
class Match:
    arg: int
    op: int
    neg: bool = False
    nums: list[int] = field(default_factory=list)  # integer-valued operators
    strs: list[bytes] = field(default_factory=list)  # string-valued operators
    cidrs: list[tuple[bytes, int]] = field(default_factory=list)  # (16 address bytes, prefix bits)


@dataclass
class Selector:
    pids: list[int] = field(default_factory=list)
    pid_neg: bool = False
    pid_follow: bool = False
    follow_bit: int = 0
    ns: list[tuple[int, bool, list[int]]] = field(default_factory=list)  # (ns index, negate, inode numbers)
    caps: tuple[int, bool, int] | None = None  # (set 0/1/2, negate, mask)
    bins: list[bytes] = field(default_factory=list)
    bin_op: int = OP_EQ
    bin_neg: bool = False
    matches: list[Match] = field(default_factory=list)
    actions: int = 0
    signal: int = 0
    override_err: int = 0
    rate_sec: int = 0


@dataclass
class Hook:
    hook_id: int
    mode: int
    flags: int
    args: list[ArgCfg]
    selectors: list[Selector]


def _put(buf: bytearray, off: int, fmt: str, *values) -> None:
    struct.pack_into("<" + fmt, buf, off, *values)


def _pack_match(buf: bytearray, base: int, m: Match) -> None:
    o = MATCH.offsets
    _put(buf, base + o["arg"], "BBBB", m.arg, m.op, 1 if m.neg else 0, 0)
    v = base + o["v"]
    if m.op in (OP_EQ, OP_PREFIX, OP_POSTFIX) and m.strs:
        vals = m.strs[:POL_MAX_VALS]
        _put(buf, base + o["arg"] + 3, "B", len(vals))
        for i, s in enumerate(vals):
            _put(buf, base + o["vlen"] + i, "B", len(s))
            buf[v + i * POL_STR_LEN: v + i * POL_STR_LEN + len(s)] = s
    elif m.cidrs:
        vals = m.cidrs[:POL_MAX_VALS]
        _put(buf, base + o["arg"] + 3, "B", len(vals))
        for i, (addr, bits) in enumerate(vals):
            _put(buf, base + o["vlen"] + i, "B", bits)
            buf[v + i * 16: v + i * 16 + 16] = addr
    else:
        vals = m.nums[:POL_MAX_VALS]
        _put(buf, base + o["arg"] + 3, "B", len(vals))
        for i, n in enumerate(vals):
            _put(buf, v + i * 8, "Q", n & 0xFFFFFFFFFFFFFFFF)


def _pack_sel(buf: bytearray, base: int, s: Selector) -> None:
    o = SEL.offsets
    _put(buf, base + o["npids"], "BBBB", len(s.pids), 1 if s.pid_neg else 0, 1 if s.pid_follow else 0, len(s.ns))
    for i, pid in enumerate(s.pids[:POL_MAX_PIDS]):
        _put(buf, base + o["pids"] + 4 * i, "I", pid)
    _put(buf, base + o["follow_bit"], "Q", s.follow_bit)
    for i, (ns, neg, vals) in enumerate(s.ns[:POL_MAX_NS]):
        nb = base + o["ns"] + NS_MATCH.size * i
        _put(buf, nb, "BBBB", ns, 1 if neg else 0, len(vals), 0)
        for k, val in enumerate(vals[:POL_MAX_NSVALS]):
            _put(buf, nb + NS_MATCH.offsets["val"] + 4 * k, "I", val)
    if s.caps:
        which, neg, mask = s.caps
        _put(buf, base + o["has_caps"], "BBBB", 1, 1 if neg else 0, which, len(s.bins))
        _put(buf, base + o["caps_mask"], "Q", mask)
    else:
        _put(buf, base + o["has_caps"] + 3, "B", len(s.bins))
    _put(buf, base + o["bin_op"], "BBBB", s.bin_op, 1 if s.bin_neg else 0, len(s.matches), 0)
    for i, b in enumerate(s.bins[:POL_MAX_BIN]):
        _put(buf, base + o["bin_len"] + i, "B", len(b))
        buf[base + o["bin"] + i * POL_STR_LEN: base + o["bin"] + i * POL_STR_LEN + len(b)] = b
    for i, m in enumerate(s.matches[:POL_MAX_MATCH]):
        _pack_match(buf, base + o["match"] + MATCH.size * i, m)
    _put(buf, base + o["actions"], "IiiI", s.actions, s.signal, s.override_err, s.rate_sec)


def pack_hook(h: Hook) -> bytes:
    buf = bytearray(HOOK.size)
    o = HOOK.offsets
    _put(buf, o["hook_id"], "IBBBBB", h.hook_id, h.mode, h.flags, len(h.args), len(h.selectors), len(h.args))
    for i, a in enumerate(h.args[:POL_MAX_ARGS]):
        _put(buf, o["args"] + 4 * i, "BBBB", a.type, a.idx, a.size, a.size_idx)
    for i, s in enumerate(h.selectors[:POL_MAX_SEL]):
        _pack_sel(buf, o["sel"] + SEL.size * i, s)
    return bytes(buf)


def check_layout(reported: dict) -> list[str]:
    """Differences between this module's layout and the helper's (empty when they agree)."""
    expect = {
        "pol_hook": HOOK.size, "pol_sel": SEL.size, "pol_match": MATCH.size, "pol_ns_match": NS_MATCH.size,
        "off_hook_args": HOOK.offsets["args"], "off_hook_sel": HOOK.offsets["sel"],
        "off_sel_pids": SEL.offsets["pids"], "off_sel_follow_bit": SEL.offsets["follow_bit"],
        "off_sel_ns": SEL.offsets["ns"], "off_sel_caps_mask": SEL.offsets["caps_mask"],
        "off_sel_bin_len": SEL.offsets["bin_len"], "off_sel_bin": SEL.offsets["bin"],
        "off_sel_match": SEL.offsets["match"], "off_sel_actions": SEL.offsets["actions"],
        "off_match_vlen": MATCH.offsets["vlen"], "off_match_v": MATCH.offsets["v"],
    }
    return [f"{k}: helper {reported.get(k)} != supervisor {v}" for k, v in expect.items() if reported.get(k) != v]
