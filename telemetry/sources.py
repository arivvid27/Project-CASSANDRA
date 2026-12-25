"""Use Tetragon or Falco as the kernel sensor instead of CASSANDRA's own eBPF helper.

Teams that already run one of them in Kubernetes keep their sensor and add CASSANDRA's intent
scoring, freezing and sealed vault on top: ``--source tetragon`` / ``--source falco``.

Each source is a stream of JSON lines, which this module translates into the same event
dictionaries the eBPF helper produces. Everything downstream (rendering, redaction, windows,
the swarm graph, the policy compiler, the vault) is unchanged.

* Tetragon: by default ``tetra getevents -o json`` (the official gRPC client, so no gRPC library
  is needed here), or ``--source-file`` for its JSON export file.
* Falco: ``--source-file`` pointing at its ``json_output`` file/pipe, or ``--source-command``.
  Falco only reports the fields a rule's ``output:`` mentions: put ``pid=%proc.pid ppid=%proc.ppid``
  (and ``%proc.cmdline`` / ``%fd.name`` for context) in your outputs, or events cannot be tied to
  a guarded agent and are counted as ``filtered``.

Neither sensor is run with privileges by CASSANDRA; it only reads their output.
"""

from __future__ import annotations

import json
import logging
import shlex
import subprocess
import threading
import time

import psutil

from core import license as license_mod
from telemetry.ebpf import AF_INET, AF_INET6, EbpfCollector, EbpfError, _Agent

log = logging.getLogger("cassandra")

SOURCES = ("ebpf", "tetragon", "falco")
DEFAULT_COMMANDS = {"tetragon": ["tetra", "getevents", "-o", "json"]}
MAX_ANCESTOR_HOPS = 32
_BLOCKING_ACTIONS = {"sigkill", "signal", "override"}
MAX_TREE = 65536

_WRITE_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")
_EXEC_TYPES = {"execve", "execveat"}
_OPEN_TYPES = {"open", "openat", "openat2", "creat"}


class TreeTracker:
    """Which guarded agent does a pid belong to? Roots are registered; children are learned from
    the parent pid a sensor reports (or, failing that, by walking /proc ancestors)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._roots: set[int] = set()
        self._owner: dict[int, int] = {}

    def add_root(self, pid: int) -> None:
        with self._lock:
            self._roots.add(pid)

    def remove_root(self, pid: int) -> None:
        with self._lock:
            self._roots.discard(pid)
            for child in [c for c, r in self._owner.items() if r == pid]:
                del self._owner[child]

    def forget(self, pid: int) -> None:
        with self._lock:
            self._owner.pop(pid, None)

    def learn(self, pid: int, root: int) -> None:
        """Another sensor already knows ``pid`` belongs to ``root``."""
        with self._lock:
            if pid != root and self._owner.get(pid) != root:
                self._remember(pid, root)

    def attribute(self, pid: int, ppid: int | None = None) -> int | None:
        with self._lock:
            if pid in self._roots:
                return pid
            if pid in self._owner:
                return self._owner[pid]
            for parent in (ppid,):
                if parent is None:
                    continue
                root = parent if parent in self._roots else self._owner.get(parent)
                if root is not None:
                    self._remember(pid, root)
                    return root
        return self._walk_ancestors(pid)

    def _remember(self, pid: int, root: int) -> None:
        if len(self._owner) >= MAX_TREE:
            self._owner.pop(next(iter(self._owner)))
        self._owner[pid] = root

    def _walk_ancestors(self, pid: int) -> int | None:
        try:
            parent = psutil.Process(pid)
            for _ in range(MAX_ANCESTOR_HOPS):
                parent = parent.parent()
                if parent is None:
                    return None
                with self._lock:
                    root = parent.pid if parent.pid in self._roots else self._owner.get(parent.pid)
                    if root is not None:
                        self._remember(pid, root)
                        return root
        except (psutil.Error, OSError):
            pass
        return None


# -- translation -----------------------------------------------------------------------------


def _split_args(text: str) -> list[str]:
    try:
        return shlex.split(text)
    except ValueError:
        return text.split()


def _tetragon_process(proc: dict) -> dict:
    return {
        "pid": int(proc.get("pid") or 0),
        "uid": int(proc.get("uid") or 0),
        "comm": (proc.get("binary") or "").rsplit("/", 1)[-1][:15],
    }


def _tetragon_flags(args: list[dict]) -> int:
    """security_file_permission carries the access mask as an int arg (MAY_WRITE = 2, MAY_APPEND = 8)."""
    for a in args:
        if "int_arg" in a:
            return 0o1 if int(a["int_arg"]) & (2 | 8) else 0
    return 0


def translate_tetragon(obj: dict) -> dict | None:
    """One Tetragon JSON event (``tetra getevents -o json`` / export file) -> an event dict."""
    if "process_exec" in obj:
        body = obj["process_exec"]
        proc, parent = body.get("process", {}), body.get("parent", {})
        binary = proc.get("binary", "")
        argv = [binary, *_split_args(proc.get("arguments", ""))]
        return {"ev": "exec", **_tetragon_process(proc), "ppid": int(parent.get("pid") or 0), "file": binary, "argv": argv}
    if "process_exit" in obj:
        body = obj["process_exit"]
        return {"ev": "exit", **_tetragon_process(body.get("process", {})),
                "ppid": int(body.get("parent", {}).get("pid") or 0)}
    for key in ("process_kprobe", "process_tracepoint", "process_uprobe"):
        if key in obj:
            return _tetragon_probe(obj[key])
    return None


def _tetragon_probe(body: dict) -> dict | None:
    proc, parent = body.get("process", {}), body.get("parent", {})
    base = {**_tetragon_process(proc), "ppid": int(parent.get("pid") or 0)}
    action = str(body.get("action", "")).replace("KPROBE_ACTION_", "").lower()
    if action in _BLOCKING_ACTIONS:
        base["action"] = action
    func = str(body.get("function_name") or body.get("subsys", "") + "/" + body.get("event", ""))
    args = body.get("args") or []
    sock = next((a["sock_arg"] for a in args if "sock_arg" in a), None)
    path = next((a["file_arg"]["path"] for a in args if "file_arg" in a and "path" in a["file_arg"]), None)
    path = path or next((a["path_arg"]["path"] for a in args if "path_arg" in a and "path" in a["path_arg"]), None)
    lowered = func.lower()
    if sock is not None and ("connect" in lowered or "sendmsg" in lowered):
        family = AF_INET6 if "6" in str(sock.get("family", "")) else AF_INET
        return {"ev": "connect", **base, "family": family, "addr": sock.get("daddr", ""), "port": int(sock.get("dport") or 0)}
    if sock is not None and "bind" in lowered:
        family = AF_INET6 if "6" in str(sock.get("family", "")) else AF_INET
        return {"ev": "bind", **base, "family": family, "addr": sock.get("saddr", ""), "port": int(sock.get("sport") or 0)}
    if path is not None:
        if "unlink" in lowered:
            return {"ev": "unlink", **base, "path": path, "arg": 0}
        if "chmod" in lowered:
            return {"ev": "chmod", **base, "path": path, "arg": 0}
        if "rename" in lowered:
            return {"ev": "rename", **base, "path": path, "path2": path}
        return {"ev": "open", **base, "path": path, "flags": _tetragon_flags(args)}
    return {"ev": "alert", **base, "source": "tetragon", "rule": body.get("policy_name") or func,
            "priority": str(body.get("action", "")).replace("KPROBE_ACTION_", "").lower() or "post",
            "output": func}


def _falco_flags(fields: dict) -> int:
    raw = str(fields.get("evt.arg.flags", "")) + "|" + str(fields.get("evt.args", ""))
    return 0o1 if any(f in raw for f in _WRITE_FLAGS) else 0


def _falco_peer(fields: dict) -> tuple[str, int] | None:
    ip, port = fields.get("fd.rip") or fields.get("fd.sip"), fields.get("fd.rport") or fields.get("fd.sport")
    if ip and port:
        return str(ip), int(port)
    name = str(fields.get("fd.name", ""))
    right = name.rsplit("->", 1)[-1]  # "10.0.0.2:51234->203.0.113.9:443"
    host, sep, port_text = right.rpartition(":")
    if sep and port_text.isdigit() and host:
        return host.strip("[]"), int(port_text)
    return None


def translate_falco(obj: dict) -> dict | None:
    """One Falco ``json_output`` alert -> an event dict (None when the alert cannot name a pid)."""
    fields = obj.get("output_fields") or {}
    pid = fields.get("proc.pid")
    if pid is None:
        return None
    base = {"pid": int(pid), "ppid": int(fields.get("proc.ppid") or 0), "uid": 0,
            "comm": str(fields.get("proc.name", ""))[:15]}
    evt = str(fields.get("evt.type", ""))
    cmdline = str(fields.get("proc.cmdline", ""))
    if evt in _EXEC_TYPES:
        argv = _split_args(cmdline) or [str(fields.get("proc.exepath", ""))]
        return {"ev": "exec", **base, "file": str(fields.get("proc.exepath") or (argv[0] if argv else "")), "argv": argv}
    if evt in _OPEN_TYPES and fields.get("fd.name"):
        return {"ev": "open", **base, "path": str(fields["fd.name"]), "flags": _falco_flags(fields)}
    if evt == "connect":
        peer = _falco_peer(fields)
        if peer:
            addr, port = peer
            return {"ev": "connect", **base, "family": AF_INET6 if ":" in addr else AF_INET, "addr": addr, "port": port}
    if evt in ("unlink", "unlinkat") and fields.get("fd.name"):
        return {"ev": "unlink", **base, "path": str(fields["fd.name"]), "arg": 0}
    return {"ev": "alert", **base, "source": "falco", "rule": str(obj.get("rule", "")),
            "priority": str(obj.get("priority", "")).lower(), "output": str(obj.get("output", cmdline))}


TRANSLATORS = {"tetragon": translate_tetragon, "falco": translate_falco}


# -- collector -------------------------------------------------------------------------------


class ExternalCollector(EbpfCollector):
    """Reads a Tetragon or Falco JSON stream; presents the same interface as the eBPF collector."""

    def __init__(
        self,
        source: str,
        command: list[str] | None = None,
        path: str | None = None,
        popen=subprocess.Popen,
    ) -> None:
        if source not in TRANSLATORS:
            raise EbpfError(f"unknown source {source!r}")
        if path:
            command = ["tail", "-n", "0", "-F", path]  # follows rotation; works on regular files and pipes
        command = command or DEFAULT_COMMANDS.get(source)
        if not command:
            raise EbpfError(
                f"--source {source} needs --source-file (its JSON output file) or --source-command"
            )
        super().__init__(command, popen=popen)
        self.source = source
        self._translate = TRANSLATORS[source]
        self._tree = TreeTracker()
        self._emitted = 0
        self._unattributed = 0

    # lifecycle ---------------------------------------------------------------------------

    def start(self, timeout: float = 5.0) -> None:
        try:
            license_mod.require("ebpf")
        except license_mod.LicenseError as exc:
            raise EbpfError(str(exc)) from exc
        try:
            self._proc = self._popen(
                self.command, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                text=True, bufsize=1,
            )
        except OSError as exc:
            raise EbpfError(f"cannot run {shlex.join(self.command)}: {exc}") from exc
        threading.Thread(target=self._read_stdout, name=f"{self.source}-reader", daemon=True).start()
        threading.Thread(target=self._read_stderr, name=f"{self.source}-stderr", daemon=True).start()
        deadline = time.monotonic() + min(timeout, 1.0)
        while time.monotonic() < deadline:  # a sensor that dies at once (bad socket, no binary) is an error
            if self._dead.is_set():
                reason = self._failure_reason()
                self.stop()
                raise EbpfError(reason)
            time.sleep(0.02)
        self._ready.set()

    def stop(self) -> None:
        proc, self._proc = self._proc, None
        if proc is None:
            return
        try:
            proc.terminate()
            proc.wait(timeout=3)
        except Exception:  # noqa: BLE001
            proc.kill()
        self._dead.set()

    # control -----------------------------------------------------------------------------

    def _send(self, command: str) -> None:  # the sensor takes no commands
        return

    def track(self, pid: int) -> None:
        with self._lock:
            self._agents.setdefault(pid, _Agent())
        self._tree.add_root(int(pid))

    def track_cgroup(self, pid: int, path: str) -> None:
        raise EbpfError("--agent-cgroup needs the built-in eBPF helper; with Tetragon/Falco name the agent's pid")

    def untrack(self, pid: int) -> None:
        self._tree.remove_root(int(pid))

    # events ------------------------------------------------------------------------------

    def _ingest(self, line: str) -> None:
        try:
            obj = json.loads(line)
        except ValueError:
            return
        if not isinstance(obj, dict):
            return
        try:
            ev = self._translate(obj)
        except (TypeError, ValueError, KeyError, AttributeError):
            log.debug("%s: could not translate event", self.source, exc_info=True)
            return
        if ev is None or not ev.get("pid"):
            self._count(filtered=1)
            return
        pid = int(ev["pid"])
        root = self._tree.attribute(pid, ev.pop("ppid", None) or None)
        if ev["ev"] == "exit":
            self._tree.forget(pid)
        if root is None:
            self._count(filtered=1)
            return
        ev["root"] = root
        ev.setdefault("tid", pid)
        ev.setdefault("ts", time.monotonic_ns())
        self._count(emitted=1)
        self.add_event(ev)

    def _count(self, emitted: int = 0, filtered: int = 0) -> None:
        self._emitted += emitted
        self._unattributed += filtered
        self._stats = {"emitted": self._emitted, "dropped": 0, "filtered": self._unattributed}

    def failure(self) -> str:
        return self._failure_reason() or f"{self.source} stream ended"




class CompanionCollector(EbpfCollector):
    """Cassandra's own helper (hard layer, process family, deny rules) plus Tetragon's event stream.

    The helper stays the source of truth for who is an agent and for everything the guard enforces.
    Tetragon adds what its policies observe. Its exec, exit and fork events are dropped (the helper
    already reports them, with the right agent), and a call Tetragon refused or killed is marked
    denied so the guard freezes and audits the agent like any other kernel refusal.
    """

    def __init__(self, command=None, tetragon_command=None, tetragon_path=None, popen=subprocess.Popen, on_spawn=None):
        super().__init__(command, popen=popen, on_spawn=on_spawn)
        self._ext = ExternalCollector("tetragon", tetragon_command, tetragon_path, popen=popen)
        self._ext.add_event = self._from_tetragon  # type: ignore[method-assign]
        self.tetragon_events = 0

    def start(self, timeout: float = 20.0) -> None:
        super().start(timeout)
        try:
            self._ext.start()
        except EbpfError:
            super().stop()
            raise

    def stop(self) -> None:
        self._ext.stop()
        super().stop()

    def track(self, pid: int) -> None:
        super().track(pid)
        self._ext._tree.add_root(int(pid))

    def untrack(self, pid: int) -> None:
        super().untrack(pid)
        self._ext._tree.remove_root(int(pid))

    def add_event(self, ev: dict, raw_line: str | None = None) -> None:
        root = ev.get("root")
        if isinstance(root, int) and root:
            # Tetragon numbers processes as the host kernel does; the helper reports both numberings
            for key in ("pid", "hpid"):
                if isinstance(ev.get(key), int) and ev[key]:
                    self._ext._tree.learn(ev[key], root)
        super().add_event(ev, raw_line)

    def _from_tetragon(self, ev: dict, raw_line: str | None = None) -> None:
        if ev.get("ev") in ("exec", "exit", "fork"):
            return
        ev["via"] = "tetragon"
        if str(ev.get("action") or ev.get("priority") or "").lower() in _BLOCKING_ACTIONS:
            ev["denied"] = True
        self.tetragon_events += 1
        super().add_event(ev, raw_line)

    def tetragon_alive(self) -> bool:
        return self._ext.alive

    def warnings(self) -> list[str]:
        out = super().warnings()
        if not self._ext.alive:
            out = [*out, "tetragon stream ended (is the Tetragon agent still running?); the guard keeps working without it"]
        elif self._ext._unattributed >= 200 and self._ext._emitted == 0:
            out = [*out, "Tetragon events never matched a guarded agent: check that this Tetragon is the one on this host"]
        return out


def tetragon_running() -> bool:
    """Is a Tetragon agent running on this host?"""
    try:
        for proc in psutil.process_iter(["name"]):
            if (proc.info.get("name") or "").startswith("tetragon") and proc.info["name"] != "tetragon-operator":
                return True
    except (psutil.Error, OSError):
        pass
    return False


def make_collector(source: str, command: str | None, path: str | None, ebpf_loader: str | None, on_spawn=None,
                   companion: bool = False) -> EbpfCollector:
    """The collector for ``--source`` (the built-in helper for ``ebpf``; with ``companion``, plus Tetragon's stream)."""
    if source == "ebpf" and companion:
        return CompanionCollector(shlex.split(ebpf_loader) if ebpf_loader else None,
                                  shlex.split(command) if command else None, path, on_spawn=on_spawn)
    if source == "ebpf":
        return EbpfCollector(shlex.split(ebpf_loader) if ebpf_loader else None, on_spawn=on_spawn)
    return ExternalCollector(source, shlex.split(command) if command else None, path)
