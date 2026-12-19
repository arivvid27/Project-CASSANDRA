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


def redact(text: str) -> str:
    """Mask obvious secrets for display and for the models. The vault keeps the raw event."""
    text = _BEARER.sub(r"\1 <redacted>", text)
    text = _URL_CREDS.sub(r"\1<redacted>\3", text)
    text = _SECRET_ASSIGN.sub(lambda m: m.group(1) + "<redacted>", text)
    return _SECRET_TOKENS.sub("<redacted>", text)


def _clean(text: str) -> str:
    """Make attacker-controlled text one inert line: no newline may start a forged kernel line."""
    text = text.replace("\n", "\\n").replace("\r", "\\r").replace("\t", " ")
    return re.sub(r"[\x00-\x1f\x7f-\x9f]", "?", text)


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


def render(ev: dict) -> Rendered | None:
    """One readable line for a kernel event, or None when it is noise (fork/exit, library reads)."""
    kind = ev.get("ev")
    pid = ev.get("pid", "?")
    comm = _clean(str(ev.get("comm", "")))
    head = f"[kernel] pid={pid} ({comm})"

    if kind == "exec":
        argv = [_clean(str(a)) for a in ev.get("argv", [])]
        binary = _clean(str(ev.get("file", "")))
        name = os.path.basename(binary)
        notes = []
        if name in NETWORK_TOOLS:
            notes.append("network tool")
        if name in INTERPRETERS and any(a in ("-c", "-e") for a in argv[1:]):
            notes.append("inline code")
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
        if not sensitive and mode == "read" and (
            path.startswith(BENIGN_READ_PREFIXES)
            or any(p in path for p in BENIGN_READ_PARTS)
            or path.endswith(BENIGN_READ_SUFFIXES)
        ):
            return None
        tag = "  [SENSITIVE FILE]" if sensitive else ""
        return Rendered(redact(f"{head} opened for {mode}: {path}{tag}"), sensitive)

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
        return Rendered(redact(f"{head} renamed {old} to {new}" + ("  [SENSITIVE FILE]" if sensitive else "")), sensitive)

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


@dataclass
class _Agent:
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
        self._dead = threading.Event()
        self._reason = ""
        self._stats: dict[str, int] = {}
        self._warnings: list[str] = []
        self._messages: list[str] = []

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
            proc.wait(timeout=3)
        except Exception:  # noqa: BLE001
            proc.terminate()
        self._dead.set()

    # -- control -------------------------------------------------------------------------

    def _send(self, command: str) -> None:
        proc = self._proc
        if proc is None or proc.stdin is None or self._dead.is_set():
            raise EbpfError("kernel telemetry helper is not running")
        try:
            proc.stdin.write(command + "\n")
            proc.stdin.flush()
        except (OSError, ValueError) as exc:
            raise EbpfError(f"cannot talk to the kernel telemetry helper: {exc}") from exc

    def track(self, pid: int) -> None:
        with self._lock:
            self._agents.setdefault(pid, _Agent())
        self._send(f"add {int(pid)}")

    def track_cgroup(self, pid: int, path: str) -> None:
        with self._lock:
            self._agents.setdefault(pid, _Agent())
        self._send(f"cgroup {int(pid)} {path}")

    def untrack(self, pid: int) -> None:
        self._send(f"del {int(pid)}")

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
        elif kind == "stats":
            self._stats = {k: int(v) for k, v in ev.items() if k != "type"}
        elif kind in ("warn", "error"):
            self._messages.append(str(ev.get("msg", "")))
            (log.error if kind == "error" else log.warning)("ebpf helper: %s", ev.get("msg"))
            if kind == "warn":
                self._warnings.append(str(ev.get("msg", "")))
        elif "ev" in ev:
            self.add_event(ev)

    def add_event(self, ev: dict) -> None:
        root = ev.get("root")
        with self._lock:
            agent = self._agents.get(root) if isinstance(root, int) else None
            if agent is None:
                return
            agent.events += 1
            agent.raw.append(json.dumps(ev, separators=(",", ":")))
            r = render(ev)
            if r is None:
                return
            if agent.lines and agent.lines[-1][0] == r.text:
                text, flagged, count = agent.lines[-1]
                agent.lines[-1] = (text, flagged, count + 1)
            else:
                agent.lines.append((r.text, r.flagged, 1))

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
