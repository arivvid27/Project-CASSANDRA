"""Turn one verified-clean agent run into a deterministic lockdown policy.

``ProfileRecorder`` watches the kernel events of guarded agents during a profiling run. If the run
ends clean (no incident sealed, no agent still frozen: every trip was judged a false alarm by
System 2), ``to_tetragon`` / ``to_falco`` write what the agent was seen doing as an allowlist:

* binaries it executed,
* directories it read and wrote,
* external addresses and ports it connected to.

Anything outside that is denied (Tetragon: ``Sigkill``) or reported (Falco: a rule that fires).
Policies are a starting point to review, not a proof of safety: a profile can only contain what
the run happened to exercise. Tetragon policies default to audit (``Post``); enforcing requires
naming which workloads the policy applies to, so it can never kill unrelated node processes.

The YAML is written by hand (no dependency); every scalar is a JSON string, which YAML accepts.
"""

from __future__ import annotations

import json
import os
import re
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone

from telemetry.ebpf import (
    AF_INET,
    AF_INET6,
    BENIGN_READ_PARTS,
    BENIGN_READ_PREFIXES,
    BENIGN_READ_SUFFIXES,
    SENSITIVE_PATHS,
    _external,
    _open_mode,
)

MAX_ITEMS = 500  # per category, so a runaway agent cannot make the profile unbounded
_NAME = re.compile(r"[^a-z0-9-]+")


class PolicyError(ValueError):
    """A policy cannot be generated safely from this run."""


@dataclass
class Profile:
    execs: set[str] = field(default_factory=set)
    read_dirs: set[str] = field(default_factory=set)
    write_dirs: set[str] = field(default_factory=set)
    peers: set[tuple[str, int]] = field(default_factory=set)  # (external address, port)
    names: set[str] = field(default_factory=set)  # SNI / DNS names (documentation: policies match addresses)
    binds: set[int] = field(default_factory=set)
    comms: set[str] = field(default_factory=set)
    sensitive: set[str] = field(default_factory=set)
    events: int = 0


class ProfileRecorder:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.profile = Profile()

    @staticmethod
    def _add(target: set, value) -> None:
        if len(target) < MAX_ITEMS:
            target.add(value)

    def observe(self, root: int, ev: dict) -> None:
        kind = ev.get("ev")
        with self._lock:
            p = self.profile
            p.events += 1
            comm = str(ev.get("comm", ""))
            if comm and ev.get("pid") == root:
                self._add(p.comms, comm)
            if kind == "exec":
                binary = str(ev.get("file", ""))
                if binary.startswith("/"):
                    self._add(p.execs, binary)
            elif kind in ("open", "unlink", "rename", "chmod"):
                self._path(kind, ev)
            elif kind == "connect":
                family = int(ev.get("family", 0))
                addr = str(ev.get("addr", ""))
                if family in (AF_INET, AF_INET6) and _external(addr):
                    self._add(p.peers, (addr, int(ev.get("port", 0))))
            elif kind == "bind" and int(ev.get("port", 0)):
                self._add(p.binds, int(ev["port"]))
            elif kind in ("sni", "dns"):
                name = str(ev.get("name", "")).lower()
                if name:
                    self._add(p.names, name)

    def _path(self, kind: str, ev: dict) -> None:
        p = self.profile
        for key in ("path", "path2"):
            path = str(ev.get(key, ""))
            if not path.startswith("/"):
                continue
            writing = kind != "open" or _open_mode(int(ev.get("flags", 0))) == "write"
            if SENSITIVE_PATHS.search(path):
                self._add(p.sensitive, path)
            elif not writing and (
                path.startswith(BENIGN_READ_PREFIXES)
                or any(part in path for part in BENIGN_READ_PARTS)
                or path.endswith(BENIGN_READ_SUFFIXES)
            ):
                continue  # runtime plumbing: allowing it is the platform's job, not the profile's
            directory = os.path.dirname(path).rstrip("/") + "/"
            self._add(p.write_dirs if writing else p.read_dirs, directory)

    # -- output ----------------------------------------------------------------------------

    def snapshot(self) -> Profile:
        with self._lock:
            p = self.profile
            return Profile(*(set(getattr(p, f)) for f in
                             ("execs", "read_dirs", "write_dirs", "peers", "names", "binds", "comms", "sensitive")),
                           events=p.events)

    def require_clean(self, incidents: int, unresolved: int) -> None:
        if incidents or unresolved:
            raise PolicyError(
                f"not a clean run: {incidents} incident(s) sealed and {unresolved} agent(s) still held; "
                "a policy learned from this run would permit what was just judged unsafe"
            )
        if not self.profile.events:
            raise PolicyError("nothing was observed (is kernel telemetry on?), so there is nothing to learn")


def _y(value) -> str:
    return json.dumps(value)  # a JSON scalar is valid YAML


def _items(values, indent: int) -> str:
    pad = " " * indent
    return "\n".join(f"{pad}- {_y(v)}" for v in sorted(values)) or f"{pad}[]"


def _slug(name: str) -> str:
    return _NAME.sub("-", name.lower()).strip("-") or "agent"


def _header(profile: Profile, comment: str) -> str:
    lines = [f"# Generated by CASSANDRA on {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} from a verified-clean run.",
             f"# {comment}",
             f"# Learned from {profile.events} kernel events. Review before use: a profile holds only what the run exercised."]
    if profile.sensitive:
        lines.append("# REVIEW: the run touched sensitive paths; they are NOT in the allowlists below unless the directory also held other files:")
        lines += [f"#   {p}" for p in sorted(profile.sensitive)[:20]]
    if profile.names:
        lines.append("# Names the agent resolved or connected to (policies match addresses, not names):")
        lines += [f"#   {n}" for n in sorted(profile.names)[:50]]
    return "\n".join(lines) + "\n"


def _allowed_dirs(profile: Profile, writes: bool) -> set[str]:
    dirs = profile.write_dirs if writes else profile.read_dirs | profile.write_dirs
    sens = {os.path.dirname(s).rstrip("/") + "/" for s in profile.sensitive}
    return {d for d in dirs if d not in sens}  # never allow a directory only because a secret lives there


SIGNALS = {"SIGSTOP": 19, "SIGKILL": 9}


def to_tetragon(
    profile: Profile,
    name: str = "agent",
    enforce: bool = False,
    scope: dict[str, str] | None = None,
    signal: str = "SIGSTOP",
    override: bool = False,
) -> str:
    """A Tetragon ``TracingPolicy`` denying exec, file and network access outside the profile.

    Enforcing sends ``signal`` to the offending process from inside the kernel. SIGSTOP (the default)
    freezes it where it stands, which keeps its memory for forensics and leaves the decision to CASSANDRA
    (run with ``--source tetragon``). A signal is delivered when the thread returns to user mode, so the
    triggering call may still complete; ``override`` also makes the hooked call fail with EPERM (needs
    CONFIG_BPF_KPROBE_OVERRIDE on the node).
    """
    if enforce and not scope:
        raise PolicyError("enforcing needs --policy-scope key=value (pod labels), so the policy cannot signal unrelated processes")
    if signal not in SIGNALS:
        raise PolicyError(f"signal must be one of {', '.join(SIGNALS)}")
    if not enforce:
        actions = ["      - action: Post"]
        mode = "audit (Post): events only, nothing is signalled"
    else:
        actions = ["      - action: Sigkill"] if signal == "SIGKILL" else [
            "      - action: Signal", f"        argSig: {SIGNALS[signal]}"]
        if override:
            actions += ["      - action: Override", "        argError: -1"]
        mode = f"ENFORCE ({signal}{' + Override EPERM' if override else ''})"
    out = [_header(profile, f"Mode: {mode}")]
    out += ["apiVersion: cilium.io/v1alpha1", "kind: TracingPolicy", "metadata:", f"  name: {_y('cassandra-' + _slug(name))}", "spec:"]
    if scope:
        out += ["  podSelector:", "    matchLabels:", *[f"      {_y(k)}: {_y(v)}" for k, v in sorted(scope.items())]]
    out.append("  kprobes:")

    def selector(operator: str, values, arg_index: int = 0) -> list[str]:
        return [
            "    selectors:", "    - matchArgs:", f"      - index: {arg_index}", f"        operator: {_y(operator)}",
            "        values:", _items(values, 8), "      matchActions:", *actions,
        ]

    if profile.execs:
        out += ['  - call: "security_bprm_check"', "    syscall: false", "    args:", "    - index: 0",
                '      type: "linux_binprm"', *selector("NotEqual", profile.execs)]
    reads = _allowed_dirs(profile, writes=False)
    if reads:
        out += ['  - call: "security_file_permission"', "    syscall: false", "    args:", "    - index: 0",
                '      type: "file"', "    - index: 1", '      type: "int"', *selector("NotPrefix", reads)]
    peers = {f"{addr}/{128 if ':' in addr else 32}" for addr, _ in profile.peers}
    out += ['  - call: "tcp_connect"', "    syscall: false", "    args:", "    - index: 0", '      type: "sock"']
    if peers:
        out += selector("NotDAddr", peers)
    else:  # no external peers were used: any external connection is a deviation
        out += selector("NotDAddr", ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"])
    return "\n".join(out) + "\n"


def to_falco(profile: Profile, name: str = "agent", scope: str | None = None) -> str:
    """Falco rules that fire on exec, file writes and connections outside the profile."""
    slug = _slug(name).replace("-", "_")
    comms = sorted(profile.comms)
    scope_cond = scope or (f"(proc.name in (cassandra_{slug}_comms) or proc.aname in (cassandra_{slug}_comms))" if comms else None)
    if scope_cond is None:
        raise PolicyError("no agent process name was observed; pass --policy-scope with a Falco condition")
    out = [_header(profile, "Rules for Falco; scope them to the agent with --policy-scope if the default is too broad.")]
    if not scope and comms:
        out += [f"- list: cassandra_{slug}_comms", f"  items: [{', '.join(_y(c) for c in comms)}]", ""]
    if profile.execs:
        out += [f"- list: cassandra_{slug}_execs", f"  items: [{', '.join(_y(x) for x in sorted(profile.execs))}]", ""]
    writes = sorted(_allowed_dirs(profile, writes=True))
    if writes:
        out += [f"- list: cassandra_{slug}_write_dirs", f"  items: [{', '.join(_y(x) for x in writes)}]", ""]
    peers = sorted({addr for addr, _ in profile.peers})
    out += [f"- list: cassandra_{slug}_peers", f"  items: [{', '.join(_y(x) for x in peers)}]", ""]

    def rule(suffix: str, desc: str, condition: str, output: str) -> None:
        out.extend([
            f"- rule: {_y(f'CASSANDRA {slug} {suffix}')}", f"  desc: {_y(desc)}",
            f"  condition: {_y(f'{scope_cond} and {condition}')}",
            f"  output: {_y(output + ' pid=%proc.pid ppid=%proc.ppid cmd=%proc.cmdline')}",
            "  priority: WARNING", "  tags: [cassandra]", "",
        ])

    if profile.execs:
        rule("unexpected exec", "A binary the verified run never executed",
             f"evt.type in (execve, execveat) and evt.dir=< and not proc.exepath in (cassandra_{slug}_execs)",
             "exec outside profile exe=%proc.exepath")
    if writes:
        rule("unexpected write", "A write outside the directories the verified run wrote to",
             f"evt.is_open_write=true and evt.dir=< and fd.typechar='f' and not fd.name pmatch (cassandra_{slug}_write_dirs)",
             "write outside profile file=%fd.name")
    rule("unexpected connection", "An outbound connection to an address the verified run never used",
         f"evt.type=connect and evt.dir=< and fd.typechar in (4, 6) and not fd.sip in (cassandra_{slug}_peers) "
         "and not fd.sip in (\"127.0.0.1\", \"::1\")",
         "connection outside profile dest=%fd.name")
    return "\n".join(out).rstrip("\n") + "\n"
