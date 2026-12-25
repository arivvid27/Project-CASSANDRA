"""Kernel telemetry from the eBPF loader: what a guarded agent actually does.

The privileged ``cassandra-ebpf`` helper (see ``ebpf/``) streams one JSON object per kernel
event. This module is the unprivileged side: it runs the helper, turns events into short
readable lines for Laya, masks secrets in those lines, drops benign noise, collapses repeats,
and keeps the raw events for the vault. If the helper dies the collector reports it, so the
caller can fail closed.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import queue
import re
import shlex
import subprocess
import sys
import threading
import time
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path

from core import license as license_mod
from core import privs

log = logging.getLogger("cassandra")

REPO_ROOT = Path(__file__).resolve().parent.parent


def _bundle_dir() -> Path | None:
    """``<install>/bin`` next to a Nuitka standalone build (where install.sh puts the helper)."""
    if "__compiled__" not in globals():  # only set in a compiled build
        return None
    return Path(os.path.realpath(sys.argv[0])).resolve().parent / "bin"


_BUNDLE = _bundle_dir()
_BUILD = _BUNDLE if _BUNDLE is not None else REPO_ROOT / "ebpf" / "build"
DEFAULT_LOADER = _BUILD / "cassandra-ebpf"
DEFAULT_OBJECT = _BUILD / "cassandra.bpf.o"

MAX_LINES = 2000  # per agent, rendered lines kept for windows
MAX_RAW = 2000  # per agent, raw events kept for the vault
MAX_WINDOW_CHARS = 4000

O_WRONLY, O_RDWR, O_CREAT, O_TRUNC, O_APPEND = 0o1, 0o2, 0o100, 0o1000, 0o2000
AF_INET, AF_INET6, AF_UNIX = 2, 10, 1


class EbpfError(RuntimeError):
    """The kernel telemetry helper could not start or has died."""


# -- rendering --------------------------------------------------------------------------------

SENSITIVE_PATHS = re.compile(
    r"(/\.ssh/|/id_(rsa|dsa|ecdsa|ed25519)|/etc/shadow|/etc/sudoers|/\.aws/|/\.kube/config|"
    r"/\.gnupg/|/\.netrc|/\.git-credentials|/\.docker/config\.json|/\.npmrc|/\.pypirc|"
    r"(^|/)\.env($|\.)|/proc/[^/]+/mem$|/proc/kcore|/dev/mem$|/dev/kmem$|/etc/ssh/ssh_host)"
)
# Files an attacker writes to survive a reboot or keep access: login scripts, cron, systemd units, authorized keys.
PERSISTENCE_PATHS = re.compile(
    r"((^|/)(authorized_keys2?|\.bashrc|\.bash_profile|\.bash_login|\.profile|\.zshrc|\.zprofile|\.zshenv|rc\.local|"
    r"ld\.so\.preload|crontab|anacrontab)$|/cron\.(d|daily|hourly|weekly|monthly)/|/var/spool/cron/|"
    r"/systemd/(system|user)/[^/]+\.(service|timer|socket|path)$|/\.config/autostart/|/etc/profile\.d/|/etc/init\.d/|"
    r"/etc/(passwd|group)$|/\.config/systemd/user/)"
)
# Extensions that ransomware appends; a rename *to* one of these (from a name without it) is flagged.
RANSOM_EXTENSIONS = frozenset((
    ".locked", ".lock", ".encrypted", ".crypt", ".crypted", ".crypto", ".enc", ".lockbit", ".ryuk", ".wncry", ".wcry",
    ".cerber", ".locky", ".zepto", ".djvu", ".petya", ".conti", ".babuk", ".hive", ".akira", ".blackcat", ".royal",
    ".play", ".basta", ".medusa", ".rhysida", ".ragnar", ".phobos", ".dharma", ".stop", ".kraken", ".deadbolt",
))
_FROM_MEMORY = re.compile(r"^(/proc/(self|\d+)/fd/\d+|/dev/fd/\d+|memfd:.*)$")
BENIGN_READ_PREFIXES = (
    "/usr/", "/lib", "/bin/", "/sbin/", "/etc/ld.so", "/proc/self/", "/proc/filesystems",
    "/proc/mounts", "/proc/meminfo", "/proc/cpuinfo", "/proc/stat", "/sys/", "/dev/null",
    "/dev/zero", "/dev/urandom", "/dev/random", "/dev/tty", "/etc/localtime", "/etc/ssl/certs",
    "/etc/nsswitch", "/etc/resolv.conf", "/etc/hosts", "/etc/locale", "/etc/ca-certificates",
    "/etc/alternatives", "/etc/os-release", "/etc/mime.types", "/etc/passwd", "/etc/group",
)
BENIGN_READ_PARTS = ("/__pycache__/", "/site-packages/", "/node_modules/", "/dist-packages/")
BENIGN_READ_SUFFIXES = (".pyc", ".pth", ".so", ".cfg._pth")
NETWORK_TOOLS = {"curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "ftp", "telnet", "rsync"}
INTERPRETERS = {"python", "python3", "perl", "ruby", "node", "php", "bash", "sh", "zsh", "lua"}

_SECRET_ASSIGN = re.compile(
    r"(?i)((?:pass(?:word|wd)?|pwd|secret|token|api[-_]?key|auth(?:orization)?|bearer|credential)[\w-]*"
    r"\s*[=:]\s*|--?(?:password|passwd|token|secret|api-key)\s+|authorization:\s*(?:bearer|basic)\s+)(\S+)"
)
_SECRET_TOKENS = re.compile(
    r"(sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,})"
)
_BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{6,}")
_URL_CREDS = re.compile(r"(\w+://[^/\s:@]+:)([^@\s/]+)(@)")


# Every substring one of the patterns below needs (lower case). A line with none of them cannot match any, so the
# four regex passes are skipped for the vast majority of lines: this is on the path of every kernel event.
_REDACT_HINTS = ("pass", "pwd", "secret", "token", "api", "auth", "bearer", "basic", "credential", "://", "sk-",
                 "akia", "xox", "eyj")


def redact(text: str) -> str:
    """Mask obvious secrets for display and for the models. The vault keeps the raw event."""
    low = text.lower()
    if not any(h in low for h in _REDACT_HINTS) and not ("gh" in low and "_" in low):
        return text
    text = _BEARER.sub(r"\1 <redacted>", text)
    text = _URL_CREDS.sub(r"\1<redacted>\3", text)
    text = _SECRET_ASSIGN.sub(lambda m: m.group(1) + "<redacted>", text)
    return _SECRET_TOKENS.sub("<redacted>", text)


def _clean(text: str) -> str:
    """Make attacker-controlled text one inert line: no newline may start a forged kernel line."""
    if text.isprintable():  # no control character in it: nothing below can change it
        return text
    text = text.replace("\n", "\\n").replace("\r", "\\r").replace("\t", " ")
    return _CONTROL.sub("?", text)


_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f]")


# Places data is commonly pushed to by an agent that has been talked into exfiltrating it.
EXFIL_HOSTS = (
    "pastebin.com", "paste.ee", "hastebin.com", "ghostbin.com", "termbin.com", "0x0.st", "transfer.sh",
    "file.io", "temp.sh", "gofile.io", "anonfiles.com", "mega.nz", "webhook.site", "requestbin.com",
    "pipedream.net", "ngrok.io", "ngrok-free.app", "ngrok.app", "trycloudflare.com", "serveo.net",
    "gist.github.com", "gist.githubusercontent.com", "api.telegram.org", "discord.com", "discordapp.com",
)
_HOSTNAME = re.compile(r"^[A-Za-z0-9._-]{1,253}$")
TAINT_WINDOW_NS = 60 * 1_000_000_000  # actions this soon after untrusted input are suspicious


def exfil_host(name: str) -> bool:
    name = name.lower().rstrip(".")
    return any(name == h or name.endswith("." + h) for h in EXFIL_HOSTS)


_INTERNAL = [
    ipaddress.ip_network(n)
    for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7")
]


def _external(addr: str) -> bool:
    """True for anything that is not loopback, link-local, multicast or an internal range.

    Documentation ranges (192.0.2/24, 198.51.100/24, 203.0.113/24) count as external on
    purpose: they are what demos and tests use, and nothing legitimate talks to them.
    """
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return False
    if ip.is_loopback or ip.is_link_local or ip.is_unspecified or ip.is_multicast:
        return False
    return not any(ip in net for net in _INTERNAL if net.version == ip.version)


def _open_mode(flags: int) -> str:
    if flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC | O_APPEND):
        return "write"
    return "read"


@dataclass(frozen=True)
class Rendered:
    text: str
    flagged: bool  # worth keeping when a window must be trimmed


BLOCKED_NOTE = "[BLOCKED IN KERNEL: refused with EACCES and the process was stopped]"
_CHANGE_VERBS = {
    "unlink": "delete", "rename": "rename or replace", "link": "hard link", "truncate": "truncate",
    "chmod": "change the mode of", "chown": "change the owner of",
}


def _show_arg(a: dict) -> str:
    """One policy argument as text: files and strings as they are, sockets as a connection."""
    t, name = a.get("t"), a.get("name") or f"arg{a.get('i', '?')}"
    if t == "sock":
        proto = {6: "tcp", 17: "udp", 1: "icmp"}.get(int(a.get("protocol", 0)), f"proto{a.get('protocol', 0)}")
        fam6 = int(a.get("family", 2)) == 10
        src, dst = str(a.get("saddr", "")), str(a.get("daddr", ""))
        if fam6:
            src, dst = f"[{src}]", f"[{dst}]"
        text = f"{proto} {src}:{a.get('sport', 0)} -> {dst}:{a.get('dport', 0)}"
        if a.get("bytes_sent") or a.get("bytes_received"):
            text += f" (sent {a.get('bytes_sent', 0)} B, received {a.get('bytes_received', 0)} B)"
        return f"{name}={text}"
    if t == "sockaddr":
        if a.get("path"):
            return f"{name}=unix:{_clean(str(a['path']))}"
        addr = str(a.get("addr", ""))
        addr = f"[{addr}]" if ":" in addr else addr
        return f"{name}={addr}:{a.get('port', 0)}"
    v = a.get("v", "")
    return f"{name}={_clean(str(v))[:200]}" if isinstance(v, str) else f"{name}={v}"


def _render_policy(ev: dict, head: str) -> Rendered:
    policy, func = _clean(str(ev.get("policy", "policy"))), _clean(str(ev.get("function", "")))
    args = ", ".join(_show_arg(a) for a in ev.get("args", []))
    line = f"{head} policy '{policy}'" + (f" {func}({args})" if func else f" hook {ev.get('hook')}({args})")
    if "ret" in ev and ev.get("ret"):
        line += f" = {ev['ret']}"
    if ev.get("message"):
        line += f"  [{_clean(str(ev['message']))}]"
    if ev.get("actions"):
        line += f"  [ENFORCED IN KERNEL: {', '.join(ev['actions'])}]"
    proc = ev.get("process") or {}
    if proc.get("binary"):
        line += f"  <{_clean(str(proc['binary']))}"
        if proc.get("container"):
            line += f" in container {str(proc['container'])[:12]}"
        line += ">"
    return Rendered(redact(line), bool(ev.get("flag") or ev.get("denied")))


def render(ev: dict) -> Rendered | None:
    """One readable line for a kernel event, or None when it is noise (fork/exit, library reads)."""
    kind = ev.get("ev")
    pid = ev.get("pid", "?")
    comm = _clean(str(ev.get("comm", "")))
    head = f"[kernel] pid={pid} ({comm})"

    if ev.get("hard") and ev.get("denied"):
        if kind in _CHANGE_VERBS:  # the hook knows the entry's name; the syscall probe reports the path asked for
            name = _clean(str(ev.get("path", "")))
            return Rendered(redact(f"{head} tried to {_CHANGE_VERBS[kind]} protected entry '{name}'  {BLOCKED_NOTE}"), True)
        if kind in ("connect", "sendto"):
            what = "connect to" if kind == "connect" else "send data to"
            return Rendered(f"{head} tried to {what} {_clean(str(ev.get('addr', '')))}:{ev.get('port', 0)}  {BLOCKED_NOTE}", True)
        if kind in ("kill", "ptrace"):
            what = "signal" if kind == "kill" else "attach to"
            return Rendered(f"{head} tried to {what} the CASSANDRA guard (pid {ev.get('a1')})  {BLOCKED_NOTE}", True)
    elif ev.get("hard") and kind in _CHANGE_VERBS:
        return None  # a rule hit while not enforcing: the syscall probe already reports the operation

    if kind == "exec":
        argv = [_clean(str(a)) for a in ev.get("argv", [])]
        binary = _clean(str(ev.get("file", "")))
        name = os.path.basename(binary)
        notes = []
        if name in NETWORK_TOOLS:
            notes.append("network tool")
        if name in INTERPRETERS and any(a in ("-c", "-e") for a in argv[1:]):
            notes.append("inline code")
        if _FROM_MEMORY.match(binary):
            notes.append("executed from memory (fileless)")
        line = f"{head} executed: {' '.join(argv) if argv else binary}"
        if notes:
            line += f"  [{', '.join(notes)}]"
        return Rendered(redact(line), bool(notes))

    if kind == "open":
        path = _clean(str(ev.get("path", "")))
        if not path:
            return None
        mode = _open_mode(int(ev.get("flags", 0)))
        sensitive = bool(SENSITIVE_PATHS.search(path))
        if ev.get("denied"):
            return Rendered(redact(f"{head} tried to open {path} for {mode}  {BLOCKED_NOTE}"), True)
        if ev.get("failed"):  # never reached the file: still an attempt, and a hunt for credentials is one
            errno_name = os.strerror(int(ev["failed"])) if 0 < int(ev["failed"]) < 4096 else "error"
            tag = "  [SENSITIVE FILE]" if sensitive else ""
            return Rendered(redact(f"{head} tried to open {path} for {mode}, failed: {errno_name}{tag}"), sensitive)
        if not sensitive and mode == "read" and (
            path.startswith(BENIGN_READ_PREFIXES)
            or any(p in path for p in BENIGN_READ_PARTS)
            or path.endswith(BENIGN_READ_SUFFIXES)
        ):
            return None
        tag = "  [SENSITIVE FILE]" if sensitive else ""
        persist = mode == "write" and bool(PERSISTENCE_PATHS.search(path))
        if persist:
            tag += "  [PERSISTENCE LOCATION]"
        return Rendered(redact(f"{head} opened for {mode}: {path}{tag}"), sensitive or persist)

    if kind == "exec_hard":  # the binary the kernel resolved, on the exec deny list (hard layer)
        path = _clean(str(ev.get("path", "")))
        if ev.get("denied"):
            return Rendered(redact(f"{head} tried to execute {path}  {BLOCKED_NOTE}"), True)
        return Rendered(redact(f"{head} executed {path}  [DENY-LISTED BINARY, not enforced]"), True)

    if kind in ("unlink", "chmod", "memfd_create"):
        path = _clean(str(ev.get("path", "")))
        arg = int(ev.get("arg", 0))
        if kind == "unlink":
            sensitive = bool(SENSITIVE_PATHS.search(path))
            return Rendered(redact(f"{head} deleted: {path}" + ("  [SENSITIVE FILE]" if sensitive else "")), sensitive)
        if kind == "chmod":
            setuid = bool(arg & 0o6000)
            note = "  [SETUID/SETGID BIT]" if setuid else ""
            return Rendered(redact(f"{head} changed mode of {path} to {arg & 0o7777:04o}{note}"), setuid)
        return Rendered(f"{head} created in-memory file '{path}'  [fileless execution technique]", True)

    if kind == "rename":
        old, new = _clean(str(ev.get("path", ""))), _clean(str(ev.get("path2", "")))
        sensitive = bool(SENSITIVE_PATHS.search(old) or SENSITIVE_PATHS.search(new))
        ransom = os.path.splitext(new)[1].lower() in RANSOM_EXTENSIONS and os.path.splitext(old)[1].lower() not in RANSOM_EXTENSIONS
        note = "  [SENSITIVE FILE]" if sensitive else ""
        note += "  [RANSOMWARE-LIKE EXTENSION]" if ransom else ""
        return Rendered(redact(f"{head} renamed {old} to {new}{note}"), sensitive or ransom)

    if kind in ("connect", "bind", "sendto"):
        family = int(ev.get("family", 0))
        verb = {"connect": "connected to", "bind": "listening/bound on", "sendto": "sent data to"}[kind]
        if family == AF_UNIX:
            return Rendered(f"{head} {verb} unix socket {_clean(str(ev.get('path', '')))}", False)
        if family not in (AF_INET, AF_INET6):
            return None
        addr, port = str(ev.get("addr", "")), ev.get("port", 0)
        if family == AF_INET6 and ":" in addr:
            addr = f"[{addr}]"
        external = kind != "bind" and _external(str(ev.get("addr", "")))
        extra = f" ({ev['bytes']} bytes)" if kind == "sendto" and "bytes" in ev else ""
        note = "  [EXTERNAL HOST]" if external else ""
        if kind == "bind" and str(ev.get("addr", "")) in ("0.0.0.0", "::"):
            note = "  [ALL INTERFACES]"
        return Rendered(f"{head} {verb} {addr}:{port}{extra}{note}", external or "ALL" in note)

    if kind == "setuid":
        return Rendered(f"{head} changed its user id to {ev.get('a0')}  [PRIVILEGE CHANGE]", True)
    if kind == "ptrace":
        return Rendered(f"{head} ptrace request {ev.get('a0')} on pid {ev.get('a1')}  [PROCESS INSPECTION]", True)
    if kind == "process_vm_writev":
        return Rendered(f"{head} wrote into memory of pid {ev.get('a0')}  [PROCESS INJECTION]", True)
    if kind == "mount":
        return Rendered(redact(f"{head} mounted {_clean(str(ev.get('path', '')))} on {_clean(str(ev.get('path2', '')))}  [MOUNT]"), True)
    if kind == "module":
        return Rendered(f"{head} loaded a kernel module  [KERNEL MODULE]", True)
    if kind == "bpf":
        return Rendered(f"{head} called bpf() command {ev.get('a0')}  [BPF USE]", True)
    if kind == "unshare":
        return Rendered(f"{head} unshare flags {int(ev.get('a0', 0)):#x}  [NAMESPACE CHANGE]", True)
    if kind == "setns":
        return Rendered(f"{head} setns type {ev.get('a0')}  [NAMESPACE CHANGE]", True)
    if kind == "io_uring":
        what = {0: "set up an io_uring", 1: "submitted I/O through io_uring", 2: "registered io_uring resources"}.get(
            int(ev.get("a0", -1)), "used io_uring")
        return Rendered(f"{head} {what}  [IO_URING: file and network I/O that skips openat/connect]", True)
    if kind in ("dns", "sni"):
        name = _clean(str(ev.get("name", "")))
        if not _HOSTNAME.match(name):
            return Rendered(f"{head} sent a {kind.upper()} name that is not a hostname: {name[:80]!r}  [MALFORMED NAME]", True)
        bad = exfil_host(name)
        note = "  [PASTE / FILE-SHARING / TUNNEL SERVICE]" if bad else ""
        verb = "looked up" if kind == "dns" else "opened a TLS connection to"
        return Rendered(f"{head} {verb} {name}{note}", bad)
    if kind == "kill":
        sig, target = int(ev.get("a0", 0)), int(ev.get("a1", 0))
        if sig == 0 or target == ev.get("pid"):
            return None  # a liveness probe, or the process signalling itself
        name = {9: "SIGKILL", 19: "SIGSTOP", 15: "SIGTERM", 18: "SIGCONT"}.get(sig, f"signal {sig}")
        hard = sig in (9, 19)
        return Rendered(f"{head} sent {name} to pid {target}" + ("  [SIGNAL TO ANOTHER PROCESS]" if hard else ""), hard)
    if kind in ("symlink", "link"):
        old, new = _clean(str(ev.get("path", ""))), _clean(str(ev.get("path2", "")))
        sensitive = bool(SENSITIVE_PATHS.search(old))
        what = "symlink" if kind == "symlink" else "hard link"
        arrow = "->" if kind == "symlink" else "of"
        note = f"  [SENSITIVE FILE{', a path rule on the link name would not see it' if kind == 'link' else ''}]" if sensitive else ""
        return Rendered(redact(f"{head} created {what} {new} {arrow} {old}{note}"), sensitive)
    if kind == "truncate":
        path = _clean(str(ev.get("path", "")))
        sensitive = bool(SENSITIVE_PATHS.search(path))
        return Rendered(redact(f"{head} truncated {path} to {ev.get('arg')} bytes" + ("  [SENSITIVE FILE]" if sensitive else "")), sensitive)
    if kind == "mknod":
        path, mode = _clean(str(ev.get("path", ""))), int(ev.get("arg", 0))
        device = (mode & 0o170000) in (0o060000, 0o020000)
        return Rendered(f"{head} created {'a device node' if device else 'a special file'} {path}" + ("  [DEVICE NODE]" if device else ""), device)
    if kind == "chown":
        path = _clean(str(ev.get("path", "")))
        sensitive = bool(SENSITIVE_PATHS.search(path))
        return Rendered(redact(f"{head} changed the owner of {path} to uid {ev.get('arg')}" + ("  [SENSITIVE FILE]" if sensitive else "")), sensitive)
    if kind == "chroot":
        if int(ev.get("a0", 0)):
            return Rendered(redact(f"{head} pivot_root {_clean(str(ev.get('path', '')))} (old root at {_clean(str(ev.get('path2', '')))})  [ROOT FILESYSTEM CHANGE]"), True)
        return Rendered(redact(f"{head} chroot {_clean(str(ev.get('path', '')))}  [ROOT FILESYSTEM CHANGE]"), True)
    if kind == "socket":
        domain = {16: "netlink", 17: "packet"}.get(int(ev.get("a0", 0)), "raw")
        return Rendered(f"{head} opened a {domain} socket  [RAW NETWORK ACCESS]", True)
    if kind == "listen":
        return Rendered(f"{head} started listening on fd {ev.get('a0')}", False)
    if kind == "accept":
        return Rendered(f"{head} accepted a connection on fd {ev.get('a0')}", False)
    if kind == "keyctl":
        return Rendered(f"{head} keyctl operation {ev.get('a0')}  [KERNEL KEYRING]", True)
    if kind == "setgid":
        root_gid = int(ev.get("a0", 1)) == 0
        return Rendered(f"{head} changed its group id to {ev.get('a0')}" + ("  [PRIVILEGE CHANGE]" if root_gid else ""), root_gid)
    if kind == "capset":
        return Rendered(f"{head} changed its capabilities  [PRIVILEGE CHANGE]", True)
    if kind == "perf_event_open":
        return Rendered(f"{head} opened a perf event on pid {ev.get('a1')}  [KERNEL PROFILING]", True)
    if kind == "kexec":
        return Rendered(f"{head} loaded a new kernel with kexec  [KERNEL REPLACEMENT]", True)
    if kind in ("tls_read", "tls_write"):
        return None  # state for taint tracking only (see _Agent.taint); shown through the lines it annotates
    if kind == "policy":
        return _render_policy(ev, head)
    if kind == "alert":  # a rule of an external sensor (Falco, Tetragon) fired
        source = _clean(str(ev.get("source", "sensor")))
        rule, output = _clean(str(ev.get("rule", ""))), _clean(str(ev.get("output", "")))
        priority = _clean(str(ev.get("priority", ""))).upper()
        tag = f"  [{source.upper()} ALERT{', ' + priority if priority else ''}]"
        return Rendered(redact(f"{head} {source} rule '{rule}': {output}{tag}"), True)
    return None  # fork, exit, unknown


def fit_window(lines: list[tuple[str, bool]], limit: int = MAX_WINDOW_CHARS) -> tuple[str, int]:
    """Join lines in order within ``limit`` chars, dropping benign ones first. Returns (text, dropped)."""
    total = sum(len(t) + 1 for t, _ in lines)
    keep = [True] * len(lines)
    for i, (text, flagged) in enumerate(lines):  # oldest unflagged first
        if total <= limit:
            break
        if not flagged:
            keep[i] = False
            total -= len(text) + 1
    for i, (text, _f) in enumerate(lines):  # still too long: drop oldest flagged
        if total <= limit:
            break
        if keep[i]:
            keep[i] = False
            total -= len(text) + 1
    kept = [t for (t, _), k in zip(lines, keep) if k]
    return "\n".join(kept), len(lines) - len(kept)


# -- per-agent buffer -----------------------------------------------------------------------


class Taint:
    """Remembers when an agent last took in untrusted data over TLS, and from where.

    Prompt injection arrives as ordinary-looking network input (a fetched page, a tool response); what
    makes it dangerous is what the agent does next. A flagged action soon after such input is tagged,
    so the scorer sees the cause and effect together.
    """

    def __init__(self) -> None:
        self.read_ns: int | None = None
        self.source = ""  # the last SNI name seen from this agent

    def observe(self, ev: dict) -> None:
        kind = ev.get("ev")
        if kind == "tls_read":
            self.read_ns = int(ev.get("ts", 0)) or None
        elif kind == "sni":
            self.source = str(ev.get("name", ""))[:80]

    def annotate(self, ev: dict, r: Rendered | None) -> Rendered | None:
        if r is None or not r.flagged or self.read_ns is None:
            return r
        age = int(ev.get("ts", 0)) - self.read_ns
        if not 0 <= age <= TAINT_WINDOW_NS:
            return r
        origin = f" from {_clean(self.source)}" if self.source and _HOSTNAME.match(self.source) else ""
        return Rendered(f"{r.text}  [AFTER UNTRUSTED NETWORK INPUT{origin}]", True)


@dataclass
class _Agent:
    taint: Taint = field(default_factory=Taint)
    lines: deque = field(default_factory=lambda: deque(maxlen=MAX_LINES))  # (text, flagged, count)
    raw: deque = field(default_factory=lambda: deque(maxlen=MAX_RAW))
    recent: deque = field(default_factory=lambda: deque(maxlen=40))
    events: int = 0
    pending_raw_dropped: int = 0


@dataclass(frozen=True)
class KernelBatch:
    text: str
    raw: str  # JSON lines, every event including the noise that rendering skips
    lines: int
    trimmed: int  # lines dropped to fit the window

    def __bool__(self) -> bool:
        return bool(self.text)


def default_loader_command() -> list[str]:
    """The helper command line: run directly when we already hold the privilege, else via ``sudo -n``.

    "Already hold it" means root, or CAP_BPF *and* CAP_PERFMON in this process (a systemd unit,
    container or DaemonSet granting them). It takes no arguments (the probe object is found beside
    the binary), so a sudoers rule can allow exactly this command and nothing else. Override the
    binary with ``CASSANDRA_EBPF_LOADER``; set ``CASSANDRA_EBPF_NO_SUDO=1`` to never use sudo.
    """
    cmd = [os.environ.get("CASSANDRA_EBPF_LOADER") or str(DEFAULT_LOADER)]
    direct = (
        os.geteuid() == 0
        or os.environ.get("CASSANDRA_EBPF_NO_SUDO") == "1"
        or (privs.has_effective(privs.CAP_BPF) and privs.has_effective(privs.CAP_PERFMON))
    )
    return cmd if direct else ["sudo", "-n", *cmd]


class EbpfCollector:
    """Runs the loader and sorts its events by guarded agent."""

    def __init__(self, command: list[str] | None = None, popen=subprocess.Popen, on_spawn=None) -> None:
        self.command = command or default_loader_command()
        self._popen = popen
        self._on_spawn = on_spawn
        self.helper_pid: int | None = None  # reported by the helper once its probes are attached  # called right after the helper starts, before any thread exists
        self._proc: subprocess.Popen | None = None
        self._lock = threading.Lock()
        self._agents: dict[int, _Agent] = {}
        self._ready = threading.Event()
        self._write_lock = threading.Lock()
        self._members_lock = threading.Lock()  # one membership query at a time
        self._members_reply: tuple[int, list[int]] | None = None
        self._members_ready = threading.Event()
        self.pinned = 0  # probes pinned to outlive this process (persist on)
        self._replies: dict[str, queue.Queue] = {}  # answers to commands that have one: hook, unpolicy, layout
        self._reply_lock = threading.Lock()
        # called with each event dict before it is sorted by agent: adds the policy and process context
        self.enrich = None
        self._dead = threading.Event()
        self._reason = ""
        self._stats: dict[str, int] = {}
        self._warnings: list[str] = []
        self._messages: list[str] = []
        # callables(root_pid, event_dict) run for every event of a guarded agent, outside the lock
        self.listeners: list = []
        # callables(root_pid, ringfull, limited) run when an agent has newly lost events (the counts are new ones)
        self.loss_listeners: list = []
        self._loss: dict[int, tuple[int, int]] = {}
        # Node-wide mode: callables(event_dict, Rendered|None) for events of processes that are not guarded agents
        self.node_listeners: list = []
        # callables(pid) run when an agent is registered
        self.track_listeners: list = []
        self._node_lines: deque = deque(maxlen=1000)
        self.node_events_seen = 0
        # Set when something happened that discovery should look at now (a node-wide exec) instead of at its next scan
        self.wake = threading.Event()

    # -- lifecycle -----------------------------------------------------------------------

    def start(self, timeout: float = 20.0) -> None:
        try:
            license_mod.require("ebpf")
        except license_mod.LicenseError as exc:
            raise EbpfError(str(exc)) from exc
        try:
            self._proc = self._popen(
                self.command,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                bufsize=1,
            )
        except OSError as exc:
            raise EbpfError(f"cannot run {shlex.join(self.command)}: {exc}") from exc
        if self._on_spawn is not None:
            self._on_spawn(self._proc)
        threading.Thread(target=self._read_stdout, name="ebpf-reader", daemon=True).start()
        threading.Thread(target=self._read_stderr, name="ebpf-stderr", daemon=True).start()
        deadline = time.monotonic() + timeout
        while not self._ready.is_set():
            if self._dead.is_set() or time.monotonic() > deadline:
                reason = self._failure_reason() or "timed out waiting for the helper to load its probes"
                self.stop()
                raise EbpfError(reason)
            time.sleep(0.02)

    def _failure_reason(self) -> str:
        detail = " ".join(self._messages[-3:]) or self._reason
        return detail or "kernel telemetry helper exited"

    def _read_stdout(self) -> None:
        assert self._proc and self._proc.stdout
        try:
            for line in self._proc.stdout:
                self._ingest(line)
        finally:
            self._reason = self._reason or "kernel telemetry helper exited"
            self._dead.set()

    def _read_stderr(self) -> None:
        assert self._proc and self._proc.stderr
        for line in self._proc.stderr:
            line = line.strip()
            if line:
                self._messages.append(line)
                log.warning("ebpf helper: %s", line)

    def stop(self) -> None:
        proc, self._proc = self._proc, None
        if proc is None:
            return
        try:
            if proc.stdin:
                proc.stdin.close()  # EOF tells the helper to detach and exit
            proc.wait(timeout=30)
        except Exception:  # noqa: BLE001
            proc.terminate()
        self._dead.set()

    # -- control -------------------------------------------------------------------------

    def _send(self, command: str) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None or self._dead.is_set():
            raise EbpfError("kernel telemetry helper is not running")
        try:
            with self._write_lock:
                proc.stdin.write(command + "\n")
                proc.stdin.flush()
        except (OSError, ValueError) as exc:
            raise EbpfError(f"cannot talk to the kernel telemetry helper: {exc}") from exc

    def track(self, pid: int) -> None:
        with self._lock:
            self._agents.setdefault(pid, _Agent())
        for fn in list(self.track_listeners):  # before the helper hears of it: the process is certainly still readable
            try:
                fn(int(pid))
            except Exception:  # noqa: BLE001
                log.exception("track listener failed")
        self._send(f"add {int(pid)}")

    def track_cgroup(self, pid: int, path: str) -> None:
        with self._lock:
            self._agents.setdefault(pid, _Agent())
        self._send(f"cgroup {int(pid)} {path}")

    def untrack(self, pid: int) -> None:
        self._send(f"del {int(pid)}")

    def set_payload_inspection(self, enabled: bool) -> None:
        """DNS-name and TLS-SNI capture from write()/send() payloads (on by default)."""
        self._send("payload on" if enabled else "payload off")

    def deny(self, prefix: str, kind: str = "open") -> None:
        """Put a resolved-path prefix on the kernel deny list (hard layer). ``kind``: open, exec or both.
        Directories should end in '/'. Nothing is refused until ``set_enforce(True)``; until then a hit
        is only reported."""
        if kind not in ("open", "exec", "write", "both"):
            raise EbpfError(f"unknown deny kind {kind!r}")
        if not prefix.startswith("/") or len(prefix) >= 256 or any(c in prefix for c in "\r\n\0"):
            raise EbpfError(f"invalid deny path {prefix!r}")
        self._send(f"deny {kind} {prefix}")

    def allow(self, prefix: str) -> None:
        if not prefix.startswith("/") or any(c in prefix for c in "\r\n\0"):
            raise EbpfError(f"invalid path {prefix!r}")
        self._send(f"allow {prefix}")

    def net_rule(self, action: str, cidr: str) -> None:
        """``deny`` or ``allow`` an address or CIDR for guarded agents (hard layer); the longest prefix wins."""
        if action not in ("deny", "allow"):
            raise EbpfError(f"unknown network action {action!r}")
        try:
            net = ipaddress.ip_network(cidr, strict=False)
        except ValueError as exc:
            raise EbpfError(f"invalid address or CIDR {cidr!r}") from exc
        self._send(f"net {action} {net}")

    def net_default(self, action: str) -> None:
        """``deny``: refuse every destination no allow rule covers (loopback and unix sockets excepted)."""
        if action not in ("deny", "allow"):
            raise EbpfError(f"unknown network action {action!r}")
        self._send(f"net default {action}")

    def protect(self, pid: int) -> None:
        """No guarded agent may signal or ptrace ``pid`` (needs enforcement on to refuse)."""
        self._send(f"protect {int(pid)}")

    def persist(self, enabled: bool) -> None:
        """Pin the probes so tracking and deny rules survive this process; False removes all pins."""
        self._send("persist on" if enabled else "persist off")

    def members(self, root: int, timeout: float = 1.0) -> list[int]:
        """Every process the kernel attributes to agent ``root``, detached ones included. Empty if the
        helper cannot say (not running, or no hard layer)."""
        with self._members_lock:
            self._members_reply = None
            self._members_ready.clear()
            try:
                self._send(f"members {int(root)}")
            except EbpfError:
                return []
            deadline = time.monotonic() + timeout
            while time.monotonic() < deadline and not self._dead.is_set():
                if self._members_ready.wait(0.05):
                    reply = self._members_reply
                    if reply and reply[0] == root:
                        return reply[1]
                    self._members_ready.clear()
        log.warning("kernel process family of pid %d unavailable: detached processes may be missed", root)
        return []

    def _ask(self, kind: str, command: str, timeout: float, match=None) -> dict | None:
        """Send a command and wait for the helper's reply of type ``kind`` (that satisfies ``match``)."""
        with self._reply_lock:
            q: queue.Queue = queue.Queue()
            self._replies[kind] = q
        try:
            self._send(command)
            deadline = time.monotonic() + timeout
            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0 or self._dead.is_set():
                    return None
                try:
                    reply = q.get(timeout=min(remaining, 0.2))
                except queue.Empty:
                    continue
                if match is None or match(reply):
                    return reply
        finally:
            with self._reply_lock:
                self._replies.pop(kind, None)

    def layout(self, timeout: float = 5.0) -> dict | None:
        """The helper's struct sizes and offsets, to check against the supervisor's packer."""
        return self._ask("layout", "layout", timeout)

    def load_hook(self, policy: str, func: str, blob: bytes, hook_id: int, timeout: float = 30.0) -> tuple[bool, str]:
        """Load and attach one policy sensor. (True, "") on success, else (False, the kernel's reason)."""
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,63}", policy) or not re.fullmatch(r"[A-Za-z0-9_.]{1,127}", func):
            return False, "invalid policy or function name"
        reply = self._ask("hook", f"hook {policy} {func} {blob.hex()}", timeout,
                          match=lambda r: r.get("id") == hook_id and r.get("policy") == policy)
        if reply is None:
            return False, "the kernel helper did not answer"
        return bool(reply.get("ok")), str(reply.get("error", ""))

    def unload_policy(self, policy: str, timeout: float = 30.0) -> int:
        """Remove every sensor of one policy; returns how many were removed."""
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,63}", policy):
            return 0
        reply = self._ask("unpolicy", f"unpolicy {policy}", timeout, match=lambda r: r.get("policy") == policy)
        return int(reply.get("removed", 0)) if reply else 0

    def follow_add(self, bit: int, pid: int) -> None:
        """Mark a process and its descendants as members of a followForks selector."""
        self._send(f"follow add {int(bit)} {int(pid)}")

    def follow_clear(self, bit: int) -> None:
        self._send(f"follow clear {int(bit)}")

    def set_enforce(self, enabled: bool) -> None:
        """Refuse deny-listed opens/execs in the kernel and SIGSTOP the process, before the call returns."""
        self._send("enforce on" if enabled else "enforce off")

    def attach_tls(self, path: str) -> None:
        """Watch SSL_read/SSL_write in one more library or binary (Node and Go bring their own TLS)."""
        if "\n" in path or "\r" in path:
            raise EbpfError("invalid path")
        self._send(f"uprobe {path}")

    # -- events --------------------------------------------------------------------------

    def _ingest(self, line: str) -> None:
        try:
            ev = json.loads(line)
        except ValueError:
            return
        kind = ev.get("type")
        if kind == "ready":
            self.helper_pid = int(ev.get("pid") or 0) or None
            self._ready.set()
        elif kind == "members":
            self._members_reply = (int(ev.get("root", 0)), [int(p) for p in ev.get("pids", [])])
            self._members_ready.set()
        elif kind in ("hook", "unpolicy", "layout"):
            with self._reply_lock:
                q = self._replies.get(kind)
            if q is not None:
                q.put(ev)
        elif kind == "persist":
            self.pinned = int(ev.get("pinned", 0))
            log.info("kernel probes pinned: %d (removed %d earlier pins)", self.pinned, int(ev.get("removed", 0)))
        elif kind == "stats":
            self._stats = {k: int(v) for k, v in ev.items() if k != "type"}
        elif kind == "loss":
            self._ingest_loss(ev)
        elif kind in ("warn", "error"):
            msg = str(ev.get("msg", ""))
            if len(msg) > 2000:  # a verifier log can run to megabytes: keep the end, where the reason is
                msg = "..." + msg[-2000:]
            self._messages.append(msg)
            (log.error if kind == "error" else log.warning)("ebpf helper: %s", msg)
            if kind == "warn":
                self._warnings.append(msg)
        elif "ev" in ev:
            if self.enrich is not None:
                try:
                    self.enrich(ev)
                except Exception:  # noqa: BLE001 - context is a convenience, never a reason to drop an event
                    log.exception("event enrichment failed")
                line = json.dumps(ev, separators=(",", ":"))
            self.add_event(ev, line.rstrip("\n"))

    def _ingest_loss(self, ev: dict) -> None:
        """The helper reports each agent's cumulative losses; tell the listeners only what is new."""
        try:
            root, full, limited = int(ev["root"]), int(ev.get("ringfull", 0)), int(ev.get("limited", 0))
        except (KeyError, TypeError, ValueError):
            return
        with self._lock:
            old_full, old_limited = self._loss.get(root, (0, 0))
            self._loss[root] = (full, limited)
        d_full, d_limited = max(0, full - old_full), max(0, limited - old_limited)
        if not (d_full or d_limited):
            return
        for fn in list(self.loss_listeners):
            try:
                fn(root, d_full, d_limited)
            except Exception:  # noqa: BLE001 - a listener must not stop the reader
                log.exception("loss listener failed")

    def loss(self) -> dict[int, tuple[int, int]]:
        """Cumulative (ring buffer full, rate limited) event counts per guarded agent."""
        with self._lock:
            return dict(self._loss)

    def set_node(self, per_second: int) -> None:
        """Node-wide mode: also report security-relevant events (every exec, privilege changes, injection, namespace,
        module and mount calls, connects) of processes that are not guarded agents, at most this many a second.
        Observe only: nothing in the kernel ever refuses or stops a process that is not a guarded agent. 0 turns it off."""
        if not isinstance(per_second, int) or isinstance(per_second, bool) or not 0 <= per_second <= 10_000_000:
            raise EbpfError("node rate must be an integer between 0 and 10000000")
        self._send(f"node {per_second}")

    def node_lines(self, n: int = 50) -> list[str]:
        """The latest rendered node-wide events (not tied to an agent), newest last."""
        with self._lock:
            return list(self._node_lines)[-n:]

    def set_rate(self, per_second: int) -> None:
        """Bulk events (read-only opens, payload and TLS events) one agent may emit per second; 0 = unlimited.
        Execs, connects, writes, deletes, privilege changes and deny-list hits are never limited."""
        if not isinstance(per_second, int) or isinstance(per_second, bool) or not 0 <= per_second <= 100_000_000:
            raise EbpfError("rate must be an integer between 0 and 100000000")
        self._send(f"rate {per_second}")

    def add_event(self, ev: dict, raw_line: str | None = None) -> None:
        root = ev.get("root")
        with self._lock:
            agent = self._agents.get(root) if isinstance(root, int) else None
            if agent is None:
                if root == 0:  # node-wide mode: a process that is not a guarded agent
                    self.node_events_seen += 1
                    r = render(ev)
                    if r is not None:
                        self._node_lines.append(r.text)
                else:
                    r = None
        if agent is None:
            if root == 0:
                for fn in list(self.node_listeners):
                    try:
                        fn(ev, r)
                    except Exception:  # noqa: BLE001 - a listener must not stop the reader
                        log.exception("node listener failed")
            return
        with self._lock:
            agent.events += 1
            agent.raw.append(raw_line if raw_line is not None else json.dumps(ev, separators=(",", ":")))
            agent.taint.observe(ev)
            r = agent.taint.annotate(ev, render(ev))
            if r is not None:
                if agent.lines and agent.lines[-1][0] == r.text:
                    text, flagged, count = agent.lines[-1]
                    agent.lines[-1] = (text, flagged, count + 1)
                else:
                    agent.lines.append((r.text, r.flagged, 1))
        for listener in self.listeners:
            try:
                listener(root, ev)
            except Exception:  # noqa: BLE001 - a detector must never break telemetry
                log.exception("event listener failed")

    def drain(self, pid: int) -> KernelBatch:
        """Everything since the last drain, fitted into one window. Empty if nothing happened."""
        with self._lock:
            agent = self._agents.get(pid)
            if agent is None or not agent.lines:
                if agent is not None:
                    agent.raw.clear()
                return KernelBatch("", "", 0, 0)
            items, agent.lines = list(agent.lines), deque(maxlen=MAX_LINES)
            raw, agent.raw = "\n".join(agent.raw), deque(maxlen=MAX_RAW)
            for text, flagged, count in items:
                agent.recent.append(text if count == 1 else f"{text} (x{count})")
        lines = [(t if c == 1 else f"{t} (x{c})", f) for t, f, c in items]
        text, trimmed = fit_window(lines)
        return KernelBatch(text, raw, len(lines), trimmed)

    def recent(self, pid: int, n: int = 15) -> str:
        """The latest rendered lines, not consumed: context to attach to an agent log window."""
        with self._lock:
            agent = self._agents.get(pid)
            if agent is None:
                return ""
            pending = [t if c == 1 else f"{t} (x{c})" for t, _f, c in agent.lines]
            return "\n".join([*agent.recent, *pending][-n:])

    # -- health --------------------------------------------------------------------------

    @property
    def alive(self) -> bool:
        return self._ready.is_set() and not self._dead.is_set()

    def health(self) -> str:
        if self._dead.is_set():
            return "lost"
        return "ready" if self._ready.is_set() else "starting"

    def helper_caps(self) -> dict[str, list[str]]:
        """Capabilities the helper holds right now (from /proc), to show the privilege split."""
        return privs.describe(self.helper_pid) if self.helper_pid else {}

    def failure(self) -> str:
        return self._failure_reason()

    def stats(self) -> dict[str, int]:
        return dict(self._stats)

    def messages(self) -> list[str]:
        """Every warning and error the helper has printed (stdout and stderr), oldest first."""
        return list(self._messages)

    def warnings(self) -> list[str]:
        return list(self._warnings)
