"""Read a Tetragon ``TracingPolicy`` and compile it into hooks for the CASSANDRA policy engine.

Tetragon users describe what the kernel should watch and enforce in ``TracingPolicy`` YAML: functions
to hook (``kprobes``, ``lsmhooks``), which arguments to read, selectors that decide whether a call
matters, and actions (post an event, ``Sigkill``, ``Signal``, ``Override``...). This module accepts that
language so the same files work here. Anything it cannot honour is a ``TracingPolicyError`` that names the
field, never a silent skip: a policy that quietly enforces less than it says is worse than none.

What is supported, and what is refused, is documented in docs/policies.md.
"""

from __future__ import annotations

import ipaddress
import os
import platform
import re
from dataclasses import dataclass, field
from typing import Callable, Iterable

from telemetry import policy_wire as w

SYSCALL_PREFIX = {"x86_64": "__x64_", "aarch64": "__arm64_"}.get(platform.machine(), "__x64_")
API = "cilium.io/v1alpha1"
KINDS = ("TracingPolicy", "TracingPolicyNamespaced")
MAX_SELECTORS = w.POL_MAX_SEL


class TracingPolicyError(ValueError):
    """The policy cannot be compiled faithfully."""


_INT_TYPES = {
    "int": (w.PA_INT, 4), "int32": (w.PA_INT, 4), "int64": (w.PA_INT, 8), "long": (w.PA_INT, 8),
    "int16": (w.PA_INT, 2), "int8": (w.PA_INT, 1),
    "uint32": (w.PA_UINT, 4), "uint": (w.PA_UINT, 4), "uint64": (w.PA_UINT, 8), "size_t": (w.PA_UINT, 8),
    "ulong": (w.PA_UINT, 8), "uint16": (w.PA_UINT, 2), "uint8": (w.PA_UINT, 1),
}
_TYPES = {
    **{k: v[0] for k, v in _INT_TYPES.items()},
    "string": w.PA_STRING, "fd": w.PA_FD, "file": w.PA_FILE, "path": w.PA_PATH, "filename": w.PA_FILENAME,
    "sock": w.PA_SOCK, "sockaddr": w.PA_SOCKADDR, "char_buf": w.PA_CHARBUF, "linux_binprm": w.PA_BPRM,
    "nop": w.PA_NOP,
}
TYPE_NAMES = {v: k for k, v in reversed(list(_TYPES.items()))}
_KNOWN_UNSUPPORTED = {
    "skb", "dentry", "inode", "cred", "capability", "kernel_cap_t", "user_namespace", "bpf_attr", "bpf_map",
    "bpf_prog", "perf_event", "load_info", "module", "net_device", "sysctl", "data_loc", "kiocb", "iov_iter",
    "char_iovec", "syscall64", "caps", "auto", "const_buf", "nf_hook_state", "socket", "size_t_ptr",
}

_TEXT_OPS = {"equal", "notequal", "prefix", "notprefix", "postfix", "notpostfix"}
_INT_OPS = {"equal", "notequal", "greaterthan", "lessthan", "mask"}
_SOCK_OPS = {"saddr", "notsaddr", "daddr", "notdaddr", "sport", "notsport", "dport", "notdport", "sportpriv",
             "notsportpriv", "dportpriv", "notdportpriv", "protocol", "family", "state"}
_SOCKADDR_OPS = {"daddr", "notdaddr", "dport", "notdport", "dportpriv", "notdportpriv", "family"}

_OP = {
    "equal": (w.OP_EQ, False), "notequal": (w.OP_EQ, True),
    "prefix": (w.OP_PREFIX, False), "notprefix": (w.OP_PREFIX, True),
    "postfix": (w.OP_POSTFIX, False), "notpostfix": (w.OP_POSTFIX, True),
    "mask": (w.OP_MASK, False), "greaterthan": (w.OP_GT, False), "lessthan": (w.OP_LT, False),
    "saddr": (w.OP_SADDR, False), "notsaddr": (w.OP_SADDR, True),
    "daddr": (w.OP_DADDR, False), "notdaddr": (w.OP_DADDR, True),
    "sport": (w.OP_SPORT, False), "notsport": (w.OP_SPORT, True),
    "dport": (w.OP_DPORT, False), "notdport": (w.OP_DPORT, True),
    "sportpriv": (w.OP_SPORTPRIV, False), "notsportpriv": (w.OP_SPORTPRIV, True),
    "dportpriv": (w.OP_DPORTPRIV, False), "notdportpriv": (w.OP_DPORTPRIV, True),
    "protocol": (w.OP_PROTOCOL, False), "family": (w.OP_FAMILY, False), "state": (w.OP_STATE, False),
}

PROTOCOLS = {"icmp": 1, "tcp": 6, "udp": 17, "icmpv6": 58, "sctp": 132, "raw": 255, "ipv6": 41, "gre": 47}
FAMILIES = {"unix": 1, "local": 1, "inet": 2, "inet6": 10, "netlink": 16, "packet": 17, "bluetooth": 31, "vsock": 40,
            "unspec": 0, "key": 15, "can": 29}
TCP_STATES = {"established": 1, "syn_sent": 2, "syn_recv": 3, "fin_wait1": 4, "fin_wait2": 5, "time_wait": 6,
              "close": 7, "close_wait": 8, "last_ack": 9, "listen": 10, "closing": 11, "new_syn_recv": 12}
CAPS = {
    name: bit for bit, name in enumerate(
        "CHOWN DAC_OVERRIDE DAC_READ_SEARCH FOWNER FSETID KILL SETGID SETUID SETPCAP LINUX_IMMUTABLE "
        "NET_BIND_SERVICE NET_BROADCAST NET_ADMIN NET_RAW IPC_LOCK IPC_OWNER SYS_MODULE SYS_RAWIO SYS_CHROOT "
        "SYS_PTRACE SYS_PACCT SYS_ADMIN SYS_BOOT SYS_NICE SYS_RESOURCE SYS_TIME SYS_TTY_CONFIG MKNOD LEASE "
        "AUDIT_WRITE AUDIT_CONTROL SETFCAP MAC_OVERRIDE MAC_ADMIN SYSLOG WAKE_ALARM BLOCK_SUSPEND AUDIT_READ "
        "PERFMON BPF CHECKPOINT_RESTORE".split()
    )
}
_NS_INDEX = {"uts": 0, "ipc": 1, "mnt": 2, "pid": 3, "pidforchildren": 3, "net": 4, "cgroup": 5, "user": 6}
_UNSUPPORTED_SELECTOR_FIELDS = {
    "matchNamespaceChanges": "matchNamespaceChanges",
    "matchCapabilityChanges": "matchCapabilityChanges",
    "matchReturnActions": "matchReturnActions",
}
_USERSPACE_ACTIONS = {"geturl", "dnslookup"}
_NOOP_ACTIONS = {"followfd", "unfollowfd", "copyfd"}  # the kernel resolves any fd to its path, no table to maintain


@dataclass
class UserAction:
    kind: str  # "GetUrl" | "DNSLookup"
    argument: str


@dataclass
class CompiledHook:
    policy: str
    func: str
    kind: str  # kprobe | lsmhook
    hook: w.Hook
    labels: list[tuple[int, str, str]]  # per args position: (function arg index, type name, label)
    message: str = ""
    tags: list[str] = field(default_factory=list)
    return_slot: int | None = None
    selector_actions: dict[int, list[UserAction]] = field(default_factory=dict)
    enforces: bool = False

    def blob(self) -> bytes:
        return w.pack_hook(self.hook)


@dataclass
class CompiledPolicy:
    name: str
    hooks: list[CompiledHook]
    source: str = ""
    warnings: list[str] = field(default_factory=list)
    follow_seeds: list[tuple[int, list[int]]] = field(default_factory=list)  # (follow bit, pids)
    annotations: dict[str, str] = field(default_factory=dict)
    namespaced: bool = False

    @property
    def flagged(self) -> bool:
        return self.annotations.get("cassandra.io/flag", "").lower() == "true" or any(h.enforces for h in self.hooks)


@dataclass
class Context:
    """What compiling needs from its surroundings."""

    next_id: Callable[[], int]
    alloc_follow_bit: Callable[[], int]
    host_ns: Callable[[str], int | None] = lambda name: None
    node_scope: bool = False


def host_namespace_inode(name: str) -> int | None:
    """The inode number of one of init's namespaces (what ``host_ns`` means), if it is readable."""
    try:
        return int(os.readlink(f"/proc/1/ns/{name}").split("[")[1].rstrip("]"))
    except (OSError, IndexError, ValueError):
        return None


def _fail(where: str, why: str) -> TracingPolicyError:
    return TracingPolicyError(f"{where}: {why}")


def _int(value, where: str) -> int:
    try:
        return int(str(value).strip(), 0)
    except ValueError:
        raise _fail(where, f"{value!r} is not an integer") from None


def _name_or_int(value, table: dict[str, int], prefixes: tuple[str, ...], where: str) -> int:
    text = str(value).strip()
    key = text.lower()
    for prefix in prefixes:
        if key.startswith(prefix):
            key = key[len(prefix):]
    if key in table:
        return table[key]
    return _int(text, where)


def _cidr(value, where: str) -> tuple[bytes, int]:
    try:
        net = ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError:
        raise _fail(where, f"{value!r} is not an address or CIDR") from None
    if net.version == 4:
        return b"\x00" * 10 + b"\xff\xff" + net.network_address.packed, 96 + net.prefixlen
    return net.network_address.packed, net.prefixlen


def _rate_seconds(value, where: str) -> int:
    text = str(value).strip().lower()
    m = re.fullmatch(r"(\d+)\s*([smhd]?)", text)
    if not m:
        raise _fail(where, f"rateLimit {value!r} is not a duration such as 30s, 5m or 1h")
    return int(m.group(1)) * {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}[m.group(2)]


def _list(spec: dict, key: str, where: str) -> list:
    value = spec.get(key)
    if value is None:
        return []
    if not isinstance(value, list):
        raise _fail(where, f"{key} must be a list")
    return value


def _string_bytes(value, where: str) -> bytes:
    raw = str(value).encode()
    if not raw:
        raise _fail(where, "an empty string cannot be matched")
    if len(raw) > w.POL_STR_LEN:
        raise _fail(where, f"{value!r} is {len(raw)} bytes; the engine compares strings up to {w.POL_STR_LEN}")
    return raw


@dataclass
class _Arg:
    index: int
    type_name: str
    type: int
    size: int
    label: str
    size_idx: int = 0xFF


def _parse_args(spec: dict, where: str, returns: bool) -> tuple[list[_Arg], _Arg | None]:
    args: list[_Arg] = []
    for i, a in enumerate(_list(spec, "args", where)):
        here = f"{where}.args[{i}]"
        if not isinstance(a, dict) or "index" not in a:
            raise _fail(here, "each argument needs an index")
        index = _int(a["index"], here + ".index")
        if not 0 <= index < 6:
            raise _fail(here, f"index {index}: the engine reads function arguments 0 to 5")
        tname = str(a.get("type", "")).lower()
        if tname in _KNOWN_UNSUPPORTED:
            raise _fail(here, f"argument type {tname!r} is not supported (supported: {', '.join(sorted(_TYPES))})")
        if tname not in _TYPES:
            raise _fail(here, f"unknown argument type {tname!r} (supported: {', '.join(sorted(_TYPES))})")
        arg = _Arg(index, tname, _TYPES[tname], _INT_TYPES.get(tname, (0, 8))[1], str(a.get("label", "")))
        if arg.type == w.PA_CHARBUF:
            if a.get("returnCopy"):
                if not returns:
                    raise _fail(here, "returnCopy needs a return probe (return: true)")
                arg.size_idx = w.POL_RET
            elif a.get("sizeFromArgIndex") is not None:
                arg.size_idx = _int(a["sizeFromArgIndex"], here + ".sizeFromArgIndex")  # counted from 0
                if not 0 <= arg.size_idx < 6:
                    raise _fail(here, "sizeFromArgIndex must name one of the function's arguments")
            elif a.get("sizeArgIndex"):
                # Tetragon counts sizeArgIndex from 1
                arg.size_idx = _int(a["sizeArgIndex"], here + ".sizeArgIndex") - 1
                if not 0 <= arg.size_idx < 6:
                    raise _fail(here, "sizeArgIndex must name one of the function's arguments (counted from 1)")
            elif "maxData" in a or "size" in a:
                arg.size = min(_int(a.get("size", a.get("maxData")), here + ".size"), w.POL_ARG_STR - 1)
            else:
                raise _fail(here, "char_buf needs sizeArgIndex or returnCopy")
        args.append(arg)
    ret = None
    if spec.get("returnArg") is not None:
        r = spec["returnArg"]
        here = f"{where}.returnArg"
        if not returns:
            r = None  # Tetragon only reads returnArg on a return probe; it has no effect here either
    if spec.get("returnArg") is not None and r is not None:
        tname = str(r.get("type", "")).lower() if isinstance(r, dict) else ""
        if tname not in _TYPES or tname in ("sock", "sockaddr", "linux_binprm", "char_buf"):
            raise _fail(here, f"return type {tname!r} is not supported (use an integer, string, fd, file or path type)")
        ret = _Arg(_int(r.get("index", 0), here + ".index"), tname, _TYPES[tname], _INT_TYPES.get(tname, (0, 8))[1],
                   str(r.get("label", "")))
    if len(args) + (1 if ret else 0) > w.POL_MAX_ARGS:
        raise _fail(where, f"at most {w.POL_MAX_ARGS} arguments can be read per hook")
    seen = set()
    for a in args:
        if a.index in seen:
            raise _fail(where, f"argument index {a.index} is listed twice")
        seen.add(a.index)
    return args, ret


def _build_match(m: dict, slot: int, arg: _Arg, where: str) -> list[w.Match]:
    op_name = {"gt": "greaterthan", "lt": "lessthan"}.get(str(m.get("operator", "")).lower(), str(m.get("operator", "")).lower())
    if op_name in ("inmap", "notinmap"):
        raise _fail(where, f"operator {m.get('operator')} (maps of values) is not supported; list the values instead")
    if op_name not in _OP:
        raise _fail(where, f"unknown operator {m.get('operator')!r}")
    allowed = (_TEXT_OPS if arg.type in w.TEXT_TYPES else _SOCK_OPS if arg.type == w.PA_SOCK else
               _SOCKADDR_OPS if arg.type == w.PA_SOCKADDR else _INT_OPS if arg.type in (w.PA_INT, w.PA_UINT) else set())
    if op_name not in allowed:
        raise _fail(where, f"operator {m.get('operator')} does not apply to a {arg.type_name} argument "
                           f"(allowed: {', '.join(sorted(allowed)) or 'none'})")
    op, neg = _OP[op_name]
    values = m.get("values")
    if op in (w.OP_SPORTPRIV, w.OP_DPORTPRIV):
        return [w.Match(slot, op, neg)]
    if not isinstance(values, list) or not values:
        raise _fail(where, "values must be a non-empty list")
    out: list[w.Match] = []
    chunks = [values[i:i + w.POL_MAX_VALS] for i in range(0, len(values), w.POL_MAX_VALS)]
    for chunk in chunks:
        match = w.Match(slot, op, neg)
        for k, v in enumerate(chunk):
            here = f"{where}.values[{k}]"
            if arg.type in w.TEXT_TYPES:
                match.strs.append(_string_bytes(v, here))
            elif op in (w.OP_SADDR, w.OP_DADDR):
                match.cidrs.append(_cidr(v, here))
            elif op == w.OP_PROTOCOL:
                match.nums.append(_name_or_int(v, PROTOCOLS, ("ipproto_",), here))
            elif op == w.OP_FAMILY:
                match.nums.append(_name_or_int(v, FAMILIES, ("af_", "pf_"), here))
            elif op == w.OP_STATE:
                match.nums.append(_name_or_int(v, TCP_STATES, ("tcp_",), here))
            else:
                match.nums.append(_int(v, here))
        out.append(match)
    return out


def _compile_selector(sel: dict, args: list[_Arg], ret_slot: int | None, ret: _Arg | None, ctx: Context, where: str,
                      policy: CompiledPolicy, may_override: bool) -> list[tuple[w.Selector, list[UserAction]]]:
    for key, label in _UNSUPPORTED_SELECTOR_FIELDS.items():
        if sel.get(key):
            raise _fail(where, f"{label} is not supported")
    s = w.Selector()
    pids = _list(sel, "matchPIDs", where)
    if len(pids) > 1:
        raise _fail(where + ".matchPIDs", "one matchPIDs entry per selector is supported")
    for p in pids:
        here = where + ".matchPIDs[0]"
        op = str(p.get("operator", "")).lower()
        if op not in ("in", "notin"):
            raise _fail(here, "operator must be In or NotIn")
        if p.get("isNamespacePID"):
            raise _fail(here, "isNamespacePID is not supported (pids are matched as the host numbers them)")
        values = [_int(v, here + ".values") for v in p.get("values", [])]
        if not values or len(values) > w.POL_MAX_PIDS:
            raise _fail(here, f"give 1 to {w.POL_MAX_PIDS} pids")
        s.pids, s.pid_neg = values, op == "notin"
        if p.get("followForks"):
            if s.pid_neg:
                raise _fail(here, "followForks goes with operator In")
            s.pid_follow = True
            s.follow_bit = 1 << ctx.alloc_follow_bit()
            policy.follow_seeds.append((s.follow_bit.bit_length() - 1, values))
    nss = _list(sel, "matchNamespaces", where)
    if len(nss) > w.POL_MAX_NS:
        raise _fail(where + ".matchNamespaces", f"at most {w.POL_MAX_NS} namespace filters per selector")
    for i, n in enumerate(nss):
        here = f"{where}.matchNamespaces[{i}]"
        name = str(n.get("namespace", "")).lower()
        if name not in _NS_INDEX:
            raise _fail(here, f"namespace {n.get('namespace')!r} is not supported (Uts, Ipc, Mnt, Pid, Net, Cgroup, User)")
        op = str(n.get("operator", "")).lower()
        if op not in ("in", "notin"):
            raise _fail(here, "operator must be In or NotIn")
        values: list[int] = []
        for v in n.get("values", []):
            if str(v) == "host_ns":
                inode = ctx.host_ns("pid" if name == "pidforchildren" else name)
                if inode is None:
                    policy.warnings.append(f"{here}: host_ns could not be read here; the filter matches nothing until the daemon runs as root")
                    inode = 0
                values.append(inode)
            else:
                values.append(_int(v, here + ".values"))
        if not values or len(values) > w.POL_MAX_NSVALS:
            raise _fail(here, f"give 1 to {w.POL_MAX_NSVALS} namespace values")
        s.ns.append((_NS_INDEX[name], op == "notin", values))
    caps = _list(sel, "matchCapabilities", where)
    if len(caps) > 1:
        raise _fail(where + ".matchCapabilities", "one matchCapabilities entry per selector is supported")
    for c in caps:
        here = where + ".matchCapabilities[0]"
        if c.get("isNamespaceCapability"):
            raise _fail(here, "isNamespaceCapability is not supported")
        which = {"effective": 0, "permitted": 1, "inheritable": 2}.get(str(c.get("type", "Effective")).lower())
        if which is None:
            raise _fail(here, "type must be Effective, Permitted or Inheritable")
        op = str(c.get("operator", "")).lower()
        if op not in ("in", "notin"):
            raise _fail(here, "operator must be In or NotIn")
        mask = 0
        for v in c.get("values", []):
            key = str(v).upper().removeprefix("CAP_")
            if key not in CAPS:
                raise _fail(here, f"unknown capability {v!r}")
            mask |= 1 << CAPS[key]
        if not mask:
            raise _fail(here, "name at least one capability")
        s.caps = (which, op == "notin", mask)
    bins = _list(sel, "matchBinaries", where)
    if len(bins) > 1:
        raise _fail(where + ".matchBinaries", "one matchBinaries entry per selector is supported")
    for b in bins:
        here = where + ".matchBinaries[0]"
        if b.get("followChildren"):
            raise _fail(here, "followChildren is not supported")
        op = str(b.get("operator", "")).lower()
        if op not in _TEXT_OPS | {"in", "notin"}:
            raise _fail(here, "operator must be In, NotIn, Prefix, NotPrefix, Postfix or NotPostfix")
        mapped = {"in": ("equal",), "notin": ("notequal",)}.get(op, (op,))[0]
        s.bin_op, s.bin_neg = _OP[mapped]
        values = b.get("values", [])
        if not values or len(values) > w.POL_MAX_BIN:
            raise _fail(here, f"give 1 to {w.POL_MAX_BIN} binaries")
        s.bins = [_string_bytes(v, here + ".values") for v in values]
    by_index = {a.index: i for i, a in enumerate(args)}
    groups: list[list[w.Match]] = []  # one group per matchArgs entry; more than one match when its values did not fit
    for i, m in enumerate(_list(sel, "matchArgs", where)):
        here = f"{where}.matchArgs[{i}]"
        idx = _int(m.get("index", -1), here + ".index")
        if idx not in by_index:
            raise _fail(here, f"index {idx} is not one of the hook's args")
        groups.append(_build_match(m, by_index[idx], args[by_index[idx]], here))
    for i, m in enumerate(_list(sel, "matchReturnArgs", where)):
        here = f"{where}.matchReturnArgs[{i}]"
        if ret is None or ret_slot is None:
            raise _fail(here, "matchReturnArgs needs returnArg and return: true")
        groups.append(_build_match(m, ret_slot, ret, here))
    userspace: list[UserAction] = []
    for i, a in enumerate(_list(sel, "matchActions", where)):
        here = f"{where}.matchActions[{i}]"
        action = str(a.get("action", "")).lower()
        if action == "post":
            pass
        elif action == "nopost":
            s.actions |= w.ACT_NOPOST
        elif action == "sigkill":
            s.actions |= w.ACT_SIGKILL
        elif action == "signal":
            sig = _int(a.get("argSig", 0), here + ".argSig")
            if not 1 <= sig <= 64:
                raise _fail(here, "argSig must be a signal number from 1 to 64")
            s.actions |= w.ACT_SIGNAL
            s.signal = sig
        elif action == "override":
            if not may_override:
                raise _fail(here, "Override cannot be combined with a return probe")
            err = _int(a.get("argError", 0), here + ".argError")
            if not err:
                raise _fail(here, "Override needs a non-zero argError (a negative errno, such as -1)")
            s.actions |= w.ACT_OVERRIDE
            s.override_err = err
        elif action in _NOOP_ACTIONS:
            pass
        elif action == "geturl":
            userspace.append(UserAction("GetUrl", str(a.get("argUrl", ""))))
        elif action == "dnslookup":
            userspace.append(UserAction("DNSLookup", str(a.get("argFqdn", ""))))
        else:
            raise _fail(here, f"action {a.get('action')!r} is not supported (Post, NoPost, Sigkill, Signal, Override, "
                              "FollowFD, UnfollowFD, CopyFD, GetUrl, DNSLookup)")
        if a.get("rateLimit") is not None:
            s.rate_sec = _rate_seconds(a["rateLimit"], here)
        for ignored in ("kernelStackTrace", "userStackTrace", "imaHash"):
            if a.get(ignored):
                policy.warnings.append(f"{here}: {ignored} is accepted and ignored")
    # Values that do not fit one match are split. For a negated match every chunk must hold (AND), which a
    # selector expresses by carrying all of them; for a plain one any chunk may hold (OR), which is one
    # selector per chunk.
    fixed: list[w.Match] = []
    expand: list[list[w.Match]] = []
    for group in groups:
        if len(group) > 1 and not group[0].neg:
            expand.append(group)
        else:
            fixed += group
    if len(expand) > 1:
        raise _fail(where, f"more than one match has over {w.POL_MAX_VALS} values; split the policy into several selectors")
    out: list[tuple[w.Selector, list[UserAction]]] = []
    for variant in (expand[0] if expand else [None]):
        copy = w.Selector(**{k: getattr(s, k) for k in s.__dataclass_fields__})
        copy.matches = list(fixed) + ([variant] if variant else [])
        if len(copy.matches) > w.POL_MAX_MATCH:
            raise _fail(where, f"needs {len(copy.matches)} argument matches; the engine supports {w.POL_MAX_MATCH} per selector")
        out.append((copy, userspace))
    return out


def _compile_hook(spec: dict, kind: str, func: str, policy: CompiledPolicy, ctx: Context, where: str) -> CompiledHook:
    returns = bool(spec.get("return"))
    args, ret = _parse_args(spec, where, returns)
    syscall = bool(spec.get("syscall")) or func.startswith("sys_") or func.startswith(SYSCALL_PREFIX + "sys_")
    if func.startswith("sys_"):
        func = SYSCALL_PREFIX + func
    selectors_spec = _list(spec, "selectors", where)
    may_override = not returns
    slots = [w.ArgCfg(a.type, a.index, a.size, a.size_idx) for a in args]
    ret_slot = None
    if ret is not None:
        ret_slot = len(slots)
        slots.append(w.ArgCfg(ret.type, w.POL_RET, ret.size))
    selectors: list[w.Selector] = []
    userspace: dict[int, list[UserAction]] = {}
    for i, sel in enumerate(selectors_spec):
        for compiled, user in _compile_selector(sel, args, ret_slot, ret, ctx, f"{where}.selectors[{i}]", policy, may_override):
            if user:
                userspace[len(selectors)] = user
            selectors.append(compiled)
    if len(selectors) > MAX_SELECTORS:
        raise _fail(where, f"needs {len(selectors)} selectors after expanding long value lists; the engine supports {MAX_SELECTORS}")
    overrides = any(s.actions & w.ACT_OVERRIDE for s in selectors)
    enforces = any(s.actions & (w.ACT_SIGKILL | w.ACT_SIGNAL | w.ACT_OVERRIDE) for s in selectors)
    mode = w.PM_FMOD if overrides else w.PM_KRETPROBE if returns else w.PM_KPROBE
    flags = (w.PF_SYSCALL if syscall else 0) | (w.PF_NODE if ctx.node_scope else 0)
    hook = w.Hook(ctx.next_id(), mode, flags, slots, selectors)
    labels = [(a.index, a.type_name, a.label) for a in args]
    if ret is not None:
        labels.append((ret.index, ret.type_name, ret.label or "return"))
    return CompiledHook(
        policy=policy.name, func=func, kind=kind, hook=hook, labels=labels,
        message=str(spec.get("message", "")), tags=[str(t) for t in spec.get("tags", []) or []],
        return_slot=ret_slot, selector_actions=userspace, enforces=enforces,
    )


def _expand_calls(spec: dict, lists: dict[str, dict], where: str) -> Iterable[tuple[dict, str]]:
    call = str(spec.get("call", ""))
    if not call:
        raise _fail(where, "call is required")
    if not call.startswith("list:"):
        yield spec, call
        return
    name = call[5:]
    lst = lists.get(name)
    if lst is None:
        raise _fail(where, f"call refers to the list {name!r}, which spec.lists does not define")
    if lst.get("pattern") or not lst.get("values"):
        raise _fail(where, f"list {name!r}: only lists with explicit values are supported")
    is_syscalls = str(lst.get("type", "")) in ("syscalls", "generic_syscalls")
    for v in lst["values"]:
        copy = dict(spec)
        copy["call"] = str(v)
        if is_syscalls:
            copy["syscall"] = True
        yield copy, str(v)


def compile_policy(doc: dict, ctx: Context, source: str = "") -> CompiledPolicy:
    """One TracingPolicy document -> hooks for the engine. Raises TracingPolicyError."""
    if not isinstance(doc, dict):
        raise TracingPolicyError("a policy must be a YAML mapping")
    kind = doc.get("kind")
    if kind not in KINDS:
        raise TracingPolicyError(f"kind must be TracingPolicy (got {kind!r})")
    if doc.get("apiVersion") and not str(doc["apiVersion"]).startswith("cilium.io/"):
        raise TracingPolicyError(f"apiVersion must be {API} (got {doc['apiVersion']!r})")
    meta = doc.get("metadata") or {}
    name = str(meta.get("name", "")).strip()
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,62}", name):
        raise TracingPolicyError("metadata.name is required (letters, digits, '.', '_' and '-')")
    spec = doc.get("spec") or {}
    policy = CompiledPolicy(name, [], source, annotations={str(k): str(v) for k, v in (meta.get("annotations") or {}).items()},
                            namespaced=kind == "TracingPolicyNamespaced")
    for selector_key in ("podSelector", "containerSelector"):
        if spec.get(selector_key):
            raise TracingPolicyError(f"spec.{selector_key} is not supported: CASSANDRA has no Kubernetes identity. "
                                     "Scope the policy with matchPIDs, matchNamespaces or matchBinaries instead")
    for key in ("options", "enforcers", "loader", "hostNetwork"):
        if spec.get(key):
            policy.warnings.append(f"spec.{key} is accepted and ignored")
    lists = {str(item.get("name")): item for item in _list(spec, "lists", "spec")}
    for key in ("tracepoints", "uprobes"):
        if spec.get(key):
            raise TracingPolicyError(f"spec.{key} are not supported yet; kprobes and lsmhooks are")
    for i, kp in enumerate(_list(spec, "kprobes", "spec")):
        for expanded, func in _expand_calls(kp, lists, f"spec.kprobes[{i}]"):
            policy.hooks.append(_compile_hook(expanded, "kprobe", func, policy, ctx, f"spec.kprobes[{i}]({func})"))
    for i, lh in enumerate(_list(spec, "lsmhooks", "spec")):
        hook = str(lh.get("hook", "")).strip()
        if not hook:
            raise TracingPolicyError(f"spec.lsmhooks[{i}]: hook is required")
        policy.hooks.append(_compile_hook({**lh, "syscall": False}, "lsmhook", "security_" + hook.removeprefix("security_"),
                                          policy, ctx, f"spec.lsmhooks[{i}]({hook})"))
    if not policy.hooks:
        raise TracingPolicyError("the policy defines no kprobes or lsmhooks")
    if len(policy.hooks) > 32:
        raise TracingPolicyError(f"the policy defines {len(policy.hooks)} hooks; at most 32 per policy")
    return policy


def load_documents(text: str, source: str = "") -> list[dict]:
    try:
        import yaml
    except ImportError as exc:  # pragma: no cover - pyyaml is a runtime dependency
        raise TracingPolicyError("PyYAML is required to read policies: pip install pyyaml") from exc
    try:
        docs = [d for d in yaml.safe_load_all(text) if d is not None]
    except yaml.YAMLError as exc:
        raise TracingPolicyError(f"{source or 'policy'}: invalid YAML: {exc}") from exc
    return docs


def compile_text(text: str, ctx: Context, source: str = "") -> list[CompiledPolicy]:
    out = []
    for doc in load_documents(text, source):
        try:
            out.append(compile_policy(doc, ctx, source))
        except TracingPolicyError as exc:
            name = (doc.get("metadata") or {}).get("name", "?") if isinstance(doc, dict) else "?"
            raise TracingPolicyError(f"{source or 'policy'} [{name}]: {exc}") from exc
    return out
