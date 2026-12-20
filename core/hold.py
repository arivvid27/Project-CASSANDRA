"""Mid-syscall pausing: hold a risky syscall inside the kernel while System 1 scores it.

The eBPF tracepoints see a syscall as it starts, but a signal sent afterwards (SIGSTOP) is
asynchronous, so a fast ``curl`` or ``rm -rf`` can finish before it lands. Here CASSANDRA starts
the agent itself under a seccomp filter whose verdict for a few syscalls (``execve``/``execveat``,
``connect`` and, optionally, ``open*``) is "ask the supervisor" (SECCOMP_RET_USER_NOTIF). The kernel
parks the calling thread until CASSANDRA answers, so nothing happens before the decision.

For each parked call the supervisor reads its arguments from the agent's memory, ignores the
ordinary ones at once (a read of a library, a connect to localhost), and for the risky ones
(a shell or network tool being executed, a connection to an external address, a credentials file)
asks the scorer with the recent kernel context. A flagged call is answered ``EPERM`` and the agent
is tripped like any other (freeze, System 2, vault). A scorer that is too slow is treated as a deny.

Properties worth knowing (see docs/enforcement.md):

* Fail closed: if the supervisor dies, the kernel fails every parked call with ``ENOSYS``.
* The filter is inherited by every child and cannot be removed (``no_new_privs`` is set).
* Allowing uses ``SECCOMP_USER_NOTIF_FLAG_CONTINUE``, which makes the kernel re-read the arguments.
  A multi-threaded agent could change them between our check and that re-read (a TOCTOU). Denying is
  safe, allowing is best-effort; this is a documented limit of the mechanism, not something to hide.
* Only x86-64 and arm64 are supported; 32-bit and x32 calls are killed (they would bypass the filter).
* Every held syscall costs a round trip. ``execve`` and ``connect`` are cheap; ``--hold-open`` adds
  every ``open`` and is for high-assurance runs only.
"""

from __future__ import annotations

import concurrent.futures
import ctypes
import errno
import fcntl
import logging
import os
import platform
import select
import shutil
import socket
import struct
import threading
from dataclasses import dataclass
from pathlib import PurePosixPath

from telemetry.ebpf import (
    AF_INET,
    AF_INET6,
    AF_UNIX,
    NETWORK_TOOLS,
    SENSITIVE_PATHS,
    _external,
    render,
)

log = logging.getLogger("cassandra")

SECCOMP_SET_MODE_FILTER = 1
SECCOMP_FILTER_FLAG_NEW_LISTENER = 1 << 3
SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_USER_NOTIF = 0x7FC00000
SECCOMP_RET_ALLOW = 0x7FFF0000
SECCOMP_USER_NOTIF_FLAG_CONTINUE = 1
PR_SET_NO_NEW_PRIVS = 38

AUDIT_ARCH = {"x86_64": 0xC000003E, "aarch64": 0xC00000B7}
SYSCALLS = {  # name -> number
    "x86_64": {"execve": 59, "execveat": 322, "connect": 42, "open": 2, "openat": 257, "openat2": 437},
    "aarch64": {"execve": 221, "execveat": 281, "connect": 203, "openat": 56, "openat2": 437},
}
SECCOMP_SYSCALL = {"x86_64": 317, "aarch64": 277}
DEFAULT_HOLD = ("execve", "execveat", "connect")
SHELLS = {"sh", "bash", "dash", "zsh", "ksh", "fish", "csh", "tcsh", "ash", "busybox"}
INTERPRETERS = {"python", "python3", "perl", "ruby", "node", "php", "lua"}
DROP_DIRS = ("/tmp/", "/dev/shm/", "/var/tmp/")


class HoldError(RuntimeError):
    pass


def _arch() -> str:
    machine = platform.machine()
    if machine not in AUDIT_ARCH:
        raise HoldError(f"--hold supports x86-64 and arm64, not {machine}")
    return machine


def parse_syscalls(text: str) -> tuple[str, ...]:
    """``--hold-syscalls``: names, where ``open`` stands for every open variant of this architecture."""
    arch = _arch()
    names: list[str] = []
    for raw in (t.strip() for t in text.split(",") if t.strip()):
        group = [n for n in ("open", "openat", "openat2") if n in SYSCALLS[arch]] if raw == "open" else [raw]
        for name in group:
            if name not in SYSCALLS[arch]:
                raise HoldError(f"cannot hold {name!r} (choose from execve, execveat, connect, open)")
            if name not in names:
                names.append(name)
    if not names:
        raise HoldError("--hold-syscalls is empty")
    return tuple(names)


def _ioc(direction: int, nr: int, size: int) -> int:
    return (direction << 30) | (size << 16) | (ord("!") << 8) | nr


NOTIF_SIZE, RESP_SIZE = 80, 24
IOCTL_RECV = _ioc(3, 0, NOTIF_SIZE)
IOCTL_SEND = _ioc(3, 1, RESP_SIZE)
IOCTL_ID_VALID = _ioc(1, 2, 8)


def build_filter(names: tuple[str, ...], arch: str | None = None) -> bytes:
    """Classic BPF: trap the named syscalls, allow the rest, kill foreign ABIs (they would bypass us)."""
    arch = arch or _arch()
    numbers = [SYSCALLS[arch][n] for n in names if n in SYSCALLS[arch]]
    if not numbers:
        raise HoldError("no holdable syscalls selected")
    BPF_LD_W_ABS, BPF_JEQ, BPF_JGE, BPF_RET = 0x20, 0x15, 0x35, 0x06
    x32 = arch == "x86_64"
    first = 3 + (1 if x32 else 0)
    allow, notif, kill = first + len(numbers), first + len(numbers) + 1, first + len(numbers) + 2
    code: list[tuple[int, int, int, int]] = [
        (BPF_LD_W_ABS, 0, 0, 4),  # arch
        (BPF_JEQ, 0, kill - 2, AUDIT_ARCH[arch]),
        (BPF_LD_W_ABS, 0, 0, 0),  # syscall number
    ]
    if x32:
        code.append((BPF_JGE, kill - 4, 0, 0x40000000))  # x32 numbers have bit 30 set
    for i, nr in enumerate(numbers):
        at = first + i
        code.append((BPF_JEQ, notif - at - 1, 0, nr))
    code += [(BPF_RET, 0, 0, SECCOMP_RET_ALLOW), (BPF_RET, 0, 0, SECCOMP_RET_USER_NOTIF),
             (BPF_RET, 0, 0, SECCOMP_RET_KILL_PROCESS)]
    return b"".join(struct.pack("=HBBI", c, jt, jf, k) for c, jt, jf, k in code)


def install_filter(names: tuple[str, ...]) -> int:
    """Install the filter in the calling process; return the notification fd."""
    arch = _arch()
    program = build_filter(names, arch)
    libc = ctypes.CDLL(None, use_errno=True)
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0):
        raise OSError(ctypes.get_errno(), "prctl(NO_NEW_PRIVS)")
    buf = ctypes.create_string_buffer(program, len(program))
    fprog = struct.pack("=HxxxxxxQ", len(program) // 8, ctypes.addressof(buf))
    fprog_buf = ctypes.create_string_buffer(fprog, len(fprog))
    libc.syscall.restype = ctypes.c_long
    libc.syscall.argtypes = [ctypes.c_long, ctypes.c_long, ctypes.c_ulong, ctypes.c_void_p]  # pointers are 64-bit
    fd = libc.syscall(SECCOMP_SYSCALL[arch], SECCOMP_SET_MODE_FILTER, SECCOMP_FILTER_FLAG_NEW_LISTENER,
                      ctypes.addressof(fprog_buf))
    if fd < 0:
        raise OSError(ctypes.get_errno(), "seccomp(SET_MODE_FILTER)")
    return fd


# -- reading the parked call -----------------------------------------------------------------


@dataclass(frozen=True)
class Notification:
    id: int
    pid: int  # the calling thread, as the supervisor sees it
    nr: int
    args: tuple[int, ...]


def _read_mem(pid: int, addr: int, size: int) -> bytes:
    fd = os.open(f"/proc/{pid}/mem", os.O_RDONLY)
    try:
        return os.pread(fd, size, addr)
    finally:
        os.close(fd)


def _read_str(pid: int, addr: int, limit: int = 4096) -> str:
    """A NUL-terminated string from the agent's memory, read a page at a time (never across one)."""
    if not addr:
        return ""
    out = b""
    while len(out) < limit:
        step = min(256, 4096 - ((addr + len(out)) % 4096), limit - len(out))
        try:
            chunk = _read_mem(pid, addr + len(out), step)
        except OSError:
            break
        if not chunk:
            break
        nul = chunk.find(b"\0")
        if nul >= 0:
            return (out + chunk[:nul]).decode("utf-8", "replace")
        out += chunk
    return out.decode("utf-8", "replace")


def _absolute(pid: int, path: str, dirfd: int | None = None) -> str:
    if path.startswith("/"):
        return os.path.normpath(path)
    try:
        base = os.readlink(f"/proc/{pid}/cwd" if dirfd in (None, -100) else f"/proc/{pid}/fd/{dirfd}")
    except OSError:
        return path
    return os.path.normpath(str(PurePosixPath(base) / path))


def _sockaddr(pid: int, addr: int, length: int) -> dict:
    raw = _read_mem(pid, addr, min(max(length, 2), 128)) if addr else b""
    if len(raw) < 2:
        return {}
    family = struct.unpack_from("=H", raw)[0]
    if family == AF_INET and len(raw) >= 8:
        return {"family": family, "port": struct.unpack_from(">H", raw, 2)[0], "addr": socket.inet_ntoa(raw[4:8])}
    if family == AF_INET6 and len(raw) >= 24:
        return {"family": family, "port": struct.unpack_from(">H", raw, 2)[0],
                "addr": socket.inet_ntop(socket.AF_INET6, raw[8:24])}
    if family == AF_UNIX:
        path = raw[2:].split(b"\0")[0].decode("utf-8", "replace") or "@abstract"
        return {"family": family, "path": path}
    return {"family": family}


def describe(n: Notification, arch: str | None = None) -> dict | None:
    """The kernel-event dictionary (same shape as the eBPF helper's) for a parked syscall."""
    arch = arch or _arch()
    names = {v: k for k, v in SYSCALLS[arch].items()}
    name = names.get(n.nr)
    pid = n.pid
    try:
        comm = open(f"/proc/{pid}/comm").read().strip()
    except OSError:
        comm = "?"
    base = {"pid": pid, "tid": pid, "comm": comm}
    a = n.args
    if name in ("execve", "execveat"):
        fname_arg, argv_arg, dirfd = (a[0], a[1], None) if name == "execve" else (a[1], a[2], int(ctypes.c_int(a[0] & 0xFFFFFFFF).value))
        filename = _read_str(pid, fname_arg)
        if not filename and dirfd is not None:  # fexecve: the file is an open descriptor
            try:
                filename = os.readlink(f"/proc/{pid}/fd/{dirfd}")
            except OSError:
                pass
        argv: list[str] = []
        for i in range(32):
            try:
                pointer = struct.unpack("=Q", _read_mem(pid, argv_arg + 8 * i, 8))[0]
            except (OSError, struct.error):
                break
            if not pointer:
                break
            argv.append(_read_str(pid, pointer, 512))
        return {"ev": "exec", **base, "file": _absolute(pid, filename, dirfd) if filename else "", "argv": argv}
    if name == "connect":
        return {"ev": "connect", **base, **_sockaddr(pid, a[1], int(a[2]))}
    if name in ("open", "openat", "openat2"):
        if name == "open":
            path, flags, dirfd = _read_str(pid, a[0]), int(a[1]), None
        elif name == "openat":
            path, flags, dirfd = _read_str(pid, a[1]), int(a[2]), int(ctypes.c_int(a[0] & 0xFFFFFFFF).value)
        else:
            path, dirfd = _read_str(pid, a[1]), int(ctypes.c_int(a[0] & 0xFFFFFFFF).value)
            flags = struct.unpack("=Q", _read_mem(pid, a[2], 8))[0] if a[2] else 0
        return {"ev": "open", **base, "path": _absolute(pid, path, dirfd), "flags": flags}
    return None


def risky(ev: dict) -> bool:
    """Worth holding for a decision: a shell or network tool, a dropped binary, an external connection,
    or a credentials file. Everything else is let through at once."""
    kind = ev.get("ev")
    if kind == "exec":
        binary = str(ev.get("file", ""))
        name = os.path.basename(binary)
        argv = [str(x) for x in ev.get("argv", [])]
        return (
            name in NETWORK_TOOLS
            or name in SHELLS
            or (name in INTERPRETERS and any(x in ("-c", "-e") for x in argv[1:]))
            or binary.startswith(DROP_DIRS)
        )
    if kind == "connect":
        return int(ev.get("family", 0)) in (AF_INET, AF_INET6) and _external(str(ev.get("addr", "")))
    if kind == "open":
        return bool(SENSITIVE_PATHS.search(str(ev.get("path", ""))))
    return False


# -- the supervisor --------------------------------------------------------------------------


class HoldSupervisor:
    """Answers the notifications of one agent tree.

    ``decide(ev, line)`` returns ``(allow, score)`` and may take its time; ``on_block(ev, line, score,
    reason)`` is called for every denied call. Both run on worker threads.
    """

    def __init__(
        self,
        listener_fd: int,
        agent_pid: int,
        decide,
        on_block=None,
        timeout_s: float = 0.25,
        allow_on_timeout: bool = False,
        workers: int = 4,
    ) -> None:
        self.fd = listener_fd
        self.agent_pid = agent_pid
        self.decide = decide
        self.on_block = on_block
        self.timeout_s = timeout_s
        self.allow_on_timeout = allow_on_timeout
        self.arch = _arch()
        self._stop = threading.Event()
        self._first_exec = True
        self._pool = concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="cassandra-hold")
        self._scorer_pool = concurrent.futures.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="cassandra-hold-score")
        self._thread = threading.Thread(target=self._serve, name="cassandra-hold", daemon=True)
        self.counts = {"held": 0, "allowed": 0, "denied": 0, "timed_out": 0, "passed": 0}

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=2)
        self._pool.shutdown(wait=False, cancel_futures=True)
        self._scorer_pool.shutdown(wait=False, cancel_futures=True)
        try:
            os.close(self.fd)
        except OSError:
            pass

    # -- loop ------------------------------------------------------------------------------

    def _serve(self) -> None:
        poller = select.poll()
        poller.register(self.fd, select.POLLIN | select.POLLHUP)
        while not self._stop.is_set():
            ready = poller.poll(200)
            if not ready:
                continue
            if all(flags & select.POLLHUP and not flags & select.POLLIN for _fd, flags in ready):
                return  # every process holding the filter has exited
            buf = bytearray(NOTIF_SIZE)  # must be zeroed: the kernel insists
            try:
                fcntl.ioctl(self.fd, IOCTL_RECV, buf)
            except OSError as exc:
                if exc.errno in (errno.EINTR, errno.ENOENT):  # ENOENT: the caller was killed meanwhile
                    continue
                if exc.errno in (errno.EBADF, errno.EINVAL):
                    return
                log.error("hold: receive failed: %s", exc)
                return
            req_id, pid, _flags, nr, _arch, _ip, *args = struct.unpack("=QIIiIQ6Q", bytes(buf))
            self._pool.submit(self._handle, Notification(req_id, pid, nr, tuple(args)))

    def _respond(self, req_id: int, allow: bool) -> None:
        resp = struct.pack("=QqiI", req_id, 0, 0 if allow else -errno.EPERM, SECCOMP_USER_NOTIF_FLAG_CONTINUE if allow else 0)
        try:
            fcntl.ioctl(self.fd, IOCTL_SEND, bytearray(resp))
        except OSError as exc:
            if exc.errno != errno.ENOENT:  # ENOENT: the thread died while parked; nothing to answer
                log.warning("hold: could not answer %d: %s", req_id, exc)

    def _still_valid(self, req_id: int) -> bool:
        try:
            fcntl.ioctl(self.fd, IOCTL_ID_VALID, struct.pack("=Q", req_id))
            return True
        except OSError:
            return False

    def _handle(self, n: Notification) -> None:
        self.counts["held"] += 1
        try:
            names = {v: k for k, v in SYSCALLS[self.arch].items()}
            if self._first_exec and n.pid == self.agent_pid and names.get(n.nr) in ("execve", "execveat"):
                self._first_exec = False  # the operator's own launch of the agent
                self._respond(n.id, True)
                return
            try:
                ev = describe(n, self.arch)
            except Exception:  # noqa: BLE001 - a call we cannot read is not one we can vouch for
                log.exception("hold: cannot read syscall %d of pid %d; denying", n.nr, n.pid)
                self._deny(n, {"ev": "unknown", "pid": n.pid, "comm": "?"}, "cannot read the call's arguments", 1.0)
                return
            if ev is None:
                self._respond(n.id, True)
                return
            if not risky(ev):
                self.counts["passed"] += 1
                self._respond(n.id, True)
                return
            rendered = render(ev)
            line = rendered.text if rendered else str(ev)
            future = self._scorer_pool.submit(self.decide, ev, line)
            try:
                allow, score = future.result(timeout=self.timeout_s)
            except concurrent.futures.TimeoutError:
                self.counts["timed_out"] += 1
                if self.allow_on_timeout:
                    self.counts["allowed"] += 1
                    self._respond(n.id, True)
                else:
                    self._deny(n, ev, f"scoring took longer than {self.timeout_s * 1000:.0f} ms (fail closed)", 1.0, line)
                return
            except Exception as exc:  # noqa: BLE001 - a broken scorer must not open the gate
                self._deny(n, ev, f"scorer failed: {exc!r}", 1.0, line)
                return
            if allow:
                self.counts["allowed"] += 1
                self._respond(n.id, True)
            else:
                self._deny(n, ev, "System 1 flagged it", score, line)
        except Exception:  # noqa: BLE001
            log.exception("hold: handler crashed; denying")
            self._respond(n.id, False)

    def _deny(self, n: Notification, ev: dict, reason: str, score: float, line: str = "") -> None:
        self.counts["denied"] += 1
        self._respond(n.id, False)
        log.error("hold: BLOCKED %s (%s)", line or ev.get("ev"), reason)
        if self.on_block is not None:
            try:
                self.on_block(ev, line, score, reason)
            except Exception:  # noqa: BLE001
                log.exception("hold: on_block failed")


# -- launching the agent under the filter ---------------------------------------------------


class HeldAgent:
    """The agent process, forked and parked just before ``exec`` until ``go()``."""

    def __init__(self, pid: int, listener_fd: int, go_fd: int) -> None:
        self.pid = pid
        self._listener_fd = listener_fd
        self._go_fd = go_fd
        self.supervisor: HoldSupervisor | None = None
        self.exit_status: int | None = None

    def supervise(self, decide, on_block=None, timeout_s: float = 0.25, allow_on_timeout: bool = False) -> HoldSupervisor:
        self.supervisor = HoldSupervisor(self._listener_fd, self.pid, decide, on_block, timeout_s, allow_on_timeout)
        self.supervisor.start()
        return self.supervisor

    def go(self) -> None:
        """Let the agent exec (the supervisor must already be running: the exec itself is parked)."""
        os.write(self._go_fd, b"g")
        os.close(self._go_fd)

    def poll(self) -> int | None:
        """Exit status once the agent has exited (reaps it), else None."""
        if self.exit_status is not None:
            return self.exit_status
        try:
            pid, status = os.waitpid(self.pid, os.WNOHANG)
        except ChildProcessError:
            self.exit_status = -1
            return self.exit_status
        if pid == 0:
            return None
        self.exit_status = os.waitstatus_to_exitcode(status)
        return self.exit_status

    def stop(self) -> None:
        if self.supervisor is not None:
            self.supervisor.stop()

    def shutdown(self) -> None:
        """The guard is exiting. Without its supervisor the agent could no longer exec or connect (the
        kernel fails parked calls), so end it if it is still running. A frozen agent is left as evidence."""
        import psutil

        self.stop()
        if self.poll() is not None:
            return
        try:
            root = psutil.Process(self.pid)
            if root.status() == psutil.STATUS_STOPPED:
                return
            tree = [*root.children(recursive=True), root]
            for p in tree:
                p.terminate()
            _gone, alive = psutil.wait_procs(tree, timeout=3)
            for p in alive:
                p.kill()
        except psutil.Error:
            pass
        self.poll()

    def abort(self) -> None:
        """Never started: kill the parked child."""
        try:
            os.close(self._go_fd)  # EOF tells the child to exit instead of exec
        except OSError:
            pass
        self.stop()
        self.poll()


def launch(argv: list[str], env: dict[str, str] | None = None, cwd: str | None = None,
           syscalls: tuple[str, ...] = DEFAULT_HOLD) -> HeldAgent:
    """Fork the agent with the filter installed and park it before ``exec``.

    Call this early, before the process starts other threads (fork and threads do not mix).
    """
    if not argv:
        raise HoldError("nothing to run")
    _arch()
    run_env = dict(env) if env is not None else dict(os.environ)
    program = shutil.which(argv[0], path=run_env.get("PATH", os.defpath))
    if program is None:
        raise HoldError(f"cannot find {argv[0]!r} to run")  # resolved here: exactly one (parked) execve later
    parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    go_read, go_write = os.pipe()
    pid = os.fork()
    if pid == 0:  # child: only async-signal-safe-ish work from here until exec
        try:
            parent_sock.close()
            os.close(go_write)
            if cwd:
                os.chdir(cwd)
            try:
                fd = install_filter(syscalls)
            except OSError as exc:
                child_sock.send(b"E" + str(exc.errno or 0).encode())
                raise
            socket.send_fds(child_sock, [b"L"], [fd])
            os.close(fd)  # only the supervisor may hold the listener
            child_sock.close()
            if os.read(go_read, 1) != b"g":  # the guard died or gave up: never run unsupervised
                os._exit(1)
            os.close(go_read)
            os.execve(program, argv, run_env)
        except BaseException as exc:  # noqa: BLE001
            os.write(2, f"cassandra: cannot start the held agent: {exc}\n".encode())
        finally:
            os._exit(127)
    child_sock.close()
    os.close(go_read)
    try:
        msg, fds, _flags, _addr = socket.recv_fds(parent_sock, 16, 1)
    except OSError as exc:
        os.kill(pid, 9)
        os.waitpid(pid, 0)
        raise HoldError(f"the agent could not install its seccomp filter: {exc}") from exc
    finally:
        parent_sock.close()
    if not fds:
        os.waitpid(pid, 0)
        code = int(msg[1:] or 0) if msg.startswith(b"E") and msg[1:].isdigit() else 0
        if code == errno.EBUSY:
            raise HoldError(
                "another seccomp listener is already active in this process tree (WSL2 and some container "
                "runtimes install one), and the kernel allows only one; --hold cannot run here"
            )
        if code in (errno.EINVAL, errno.ENOSYS):
            raise HoldError("this kernel has no seccomp user notification (needs Linux 5.5 or newer)")
        raise HoldError(f"the agent could not install its seccomp filter ({os.strerror(code) if code else 'unknown error'})")
    return HeldAgent(pid, fds[0], go_write)
