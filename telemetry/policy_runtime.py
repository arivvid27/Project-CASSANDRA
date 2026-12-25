"""Runs Tetragon TracingPolicies on the built-in sensor: load, reload, unload, and give events meaning.

Each policy is its own set of kernel sensors. A policy that fails to load is reported and the rest
keep running; removing a policy file removes only its sensors.
"""
from __future__ import annotations

import hashlib
import itertools
import logging
import os
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path

from . import policy_wire as w
from . import tracing_policy as tp
from .process_context import ProcessCache

log = logging.getLogger("cassandra.policy")

ENFORCING = w.ACT_SIGKILL | w.ACT_SIGNAL | w.ACT_OVERRIDE
MAX_FOLLOW_BITS = 64
USER_ACTION_INTERVAL = 1.0  # at most one GetUrl or DNSLookup per hook per second


@dataclass
class Loaded:
    name: str
    source: str
    digest: str
    policy: tp.CompiledPolicy
    ok: bool = True
    error: str = ""
    bits: list[int] = field(default_factory=list)


def policy_files(paths: list[str]) -> list[Path]:
    out: list[Path] = []
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            out += sorted(f for f in p.iterdir() if f.suffix in (".yaml", ".yml", ".json") and f.is_file())
        elif p.exists():
            out.append(p)
    return out


def check_files(paths: list[str], node_scope: bool = False) -> list[str]:
    """Compile without loading anything (no privilege needed). Returns one problem per line; empty means fine."""
    problems: list[str] = []
    ids, bits = itertools.count(1), itertools.count(0)
    ctx = tp.Context(lambda: next(ids), lambda: next(bits) % MAX_FOLLOW_BITS, tp.host_namespace_inode, node_scope)
    for f in policy_files(paths):
        try:
            tp.compile_text(f.read_text(), ctx, str(f))
        except (tp.TracingPolicyError, OSError, ValueError) as exc:
            problems.append(f"{f}: {exc}")
    return problems


class PolicyManager:
    def __init__(self, collector, paths: list[str], node_scope: bool = False, on_event=None) -> None:
        self.collector = collector
        self.paths = list(paths)
        self.node_scope = node_scope
        self.cache = ProcessCache()
        self.loaded: dict[str, Loaded] = {}  # policy name -> state
        self.failures: dict[str, str] = {}  # source -> why it could not be compiled
        self._hooks: dict[int, tp.CompiledHook] = {}
        self._ids = itertools.count(1)
        self._free_bits = list(range(MAX_FOLLOW_BITS))
        self._lock = threading.RLock()
        self._digests: dict[str, str] = {}
        self._pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="cassandra-policy-action")
        self._last_action: dict[tuple[int, str], float] = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.on_event = on_event
        track_listeners = getattr(collector, "track_listeners", None)
        if track_listeners is not None:
            track_listeners.append(self.cache.snapshot)

    # -- loading ---------------------------------------------------------------------------------

    def _alloc_bit(self) -> int:
        if not self._free_bits:
            raise tp.TracingPolicyError("too many followForks selectors (the limit is 64 across all policies)")
        return self._free_bits.pop(0)

    def _context(self) -> tp.Context:
        return tp.Context(lambda: next(self._ids), self._alloc_bit, tp.host_namespace_inode, self.node_scope)

    def load_all(self) -> None:
        with self._lock:
            for f in policy_files(self.paths):
                self._load_file(f)

    def _load_file(self, f: Path) -> None:
        source = str(f)
        try:
            text = f.read_text()
        except OSError as exc:
            self.failures[source] = str(exc)
            log.error("policy %s: %s", source, exc)
            return
        digest = hashlib.sha256(text.encode()).hexdigest()
        self._digests[source] = digest
        self.failures.pop(source, None)
        before_bits = list(self._free_bits)
        try:
            policies = tp.compile_text(text, self._context(), source)
        except (tp.TracingPolicyError, ValueError) as exc:
            self._free_bits = before_bits
            self.failures[source] = str(exc)
            log.error("policy %s was not loaded: %s", source, exc)
            return
        for pol in policies:
            if pol.name in self.loaded:
                self.failures[f"{source}:{pol.name}"] = "another policy file already defines this name"
                log.error("policy %s: the name %r is already loaded from %s", source, pol.name, self.loaded[pol.name].source)
                continue
            self._install(pol, source, digest)

    def _install(self, pol: tp.CompiledPolicy, source: str, digest: str) -> None:
        state = Loaded(pol.name, source, digest, pol)
        state.bits = [b for b, _ in pol.follow_seeds]
        for w_ in pol.warnings:
            log.warning("policy %s: %s", pol.name, w_)
        for hook in pol.hooks:
            ok, why = self.collector.load_hook(pol.name, hook.func, hook.blob(), hook.hook.hook_id)
            if not ok:
                state.ok, state.error = False, f"{hook.func}: {why}"
                break
            self._hooks[hook.hook.hook_id] = hook
        if not state.ok:
            self.collector.unload_policy(pol.name)
            for hook in pol.hooks:
                self._hooks.pop(hook.hook.hook_id, None)
            self._release_bits(state)
            log.error("policy %s was not loaded: %s", pol.name, state.error)
        else:
            for bit, pids in pol.follow_seeds:
                for pid in pids:
                    self.collector.follow_add(bit, pid)
            log.info("policy %s loaded: %d sensor(s)", pol.name, len(pol.hooks))
        self.loaded[pol.name] = state

    def _release_bits(self, state: Loaded) -> None:
        for bit in state.bits:
            self.collector.follow_clear(bit)
            if bit not in self._free_bits:
                self._free_bits.append(bit)
        self._free_bits.sort()

    def unload(self, name: str) -> bool:
        with self._lock:
            state = self.loaded.pop(name, None)
            if state is None:
                return False
            self.collector.unload_policy(name)
            for hook in state.policy.hooks:
                self._hooks.pop(hook.hook.hook_id, None)
            self._release_bits(state)
            log.info("policy %s unloaded", name)
            return True

    def reload(self) -> None:
        """Make the loaded set match the files: new ones load, changed ones are replaced, removed ones go."""
        with self._lock:
            files = {str(f): f for f in policy_files(self.paths)}
            for source in [s for s in self._digests if s not in files]:
                for name in [n for n, st in self.loaded.items() if st.source == source]:
                    self.unload(name)
                self._digests.pop(source, None)
                self.failures.pop(source, None)
            for source, f in files.items():
                try:
                    digest = hashlib.sha256(f.read_bytes()).hexdigest()
                except OSError:
                    continue
                if self._digests.get(source) == digest:
                    continue
                for name in [n for n, st in self.loaded.items() if st.source == source]:
                    self.unload(name)
                self._load_file(f)

    def start(self, interval: float = 0.0) -> None:
        """Load everything; with an interval, keep watching the files for changes."""
        self.load_all()
        if interval > 0:
            self._thread = threading.Thread(target=self._watch, args=(interval,), name="cassandra-policy-reload", daemon=True)
            self._thread.start()

    def _watch(self, interval: float) -> None:
        while not self._stop.wait(interval):
            try:
                self.reload()
            except Exception:  # noqa: BLE001 - a bad edit must not stop the watcher
                log.exception("policy reload failed")

    def stop(self, unload: bool = True) -> None:
        self._stop.set()
        if unload:
            with self._lock:
                for name in list(self.loaded):
                    self.unload(name)
        self._pool.shutdown(wait=False, cancel_futures=True)

    def status(self) -> list[str]:
        with self._lock:
            lines = [f"{n}: {'running, ' + str(len(s.policy.hooks)) + ' sensor(s)' if s.ok else 'failed: ' + s.error}"
                     for n, s in sorted(self.loaded.items())]
            lines += [f"{src}: not loaded: {why}" for src, why in sorted(self.failures.items())]
        return lines

    # -- events ------------------------------------------------------------------------------------

    def enrich(self, ev: dict) -> None:
        """Called on every kernel event before it is stored: add the policy it belongs to and the process context."""
        kind = ev.get("ev")
        self.cache.observe(ev)
        if kind not in ("policy", "exec") and not ev.get("denied"):
            return
        pid = ev.get("pid")
        if isinstance(pid, int):
            ctx = self.cache.context(pid, ev.get("ppid") if isinstance(ev.get("ppid"), int) else None,
                                     ev.get("root") if isinstance(ev.get("root"), int) else None)
            if ctx:
                ev["process"] = ctx
        if kind != "policy":
            return
        with self._lock:
            hook = self._hooks.get(ev.get("hook"))
            state = self.loaded.get(hook.policy) if hook else None
        if hook is None:
            return
        ev["policy"], ev["function"] = hook.policy, hook.func
        if hook.message:
            ev["message"] = hook.message
        if hook.tags:
            ev["tags"] = hook.tags
        names = {idx: label for idx, _t, label in hook.labels if label}
        for a in ev.get("args", []):
            if a.get("i") in names:
                a["name"] = names[a["i"]]
        acted = int(ev.get("acted", 0))
        if acted & ENFORCING:
            ev["denied"] = True
            ev["actions"] = [n for bit, n in ((w.ACT_SIGKILL, "Sigkill"), (w.ACT_SIGNAL, "Signal"), (w.ACT_OVERRIDE, "Override")) if acted & bit]
        if (state and state.policy.flagged and ev.get("sel", -1) >= 0) or acted & ENFORCING:
            ev["flag"] = True
        for action in hook.selector_actions.get(ev.get("sel", -1), []):
            self._run_user_action(hook, action, ev)

    def _run_user_action(self, hook: tp.CompiledHook, action: tp.UserAction, ev: dict) -> None:
        key = (hook.hook.hook_id, action.kind)
        now = time.monotonic()
        with self._lock:
            if now - self._last_action.get(key, 0.0) < USER_ACTION_INTERVAL:
                return
            self._last_action[key] = now
        try:
            self._pool.submit(self._do_action, action)
        except RuntimeError:
            pass

    @staticmethod
    def _do_action(action: tp.UserAction) -> None:
        try:
            if action.kind == "GetUrl":
                if not action.argument.startswith(("http://", "https://")):
                    return
                urllib.request.urlopen(action.argument, timeout=5).close()  # noqa: S310 - scheme checked above
            elif action.kind == "DNSLookup":
                import socket
                socket.getaddrinfo(action.argument, None)
        except Exception as exc:  # noqa: BLE001 - a failing callback is logged, never raised
            log.warning("policy action %s %s failed: %s", action.kind, action.argument, exc)
