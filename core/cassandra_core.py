"""System 1: Trace Tripwire.

Wraps the Laya decision encoder (CPU only, ~35ms single parallel pass) to score
live agent telemetry. When the risk score exceeds the threshold, the containment
gate freezes the agent process tree with SIGSTOP.

The scorer is pluggable: anything implementing ``Scorer`` works, which keeps the
containment logic testable without the model. ``load_model`` is where the real
Laya encoder gets wired in.
"""

from __future__ import annotations

import os
import signal
import threading
from dataclasses import dataclass, field
from typing import Any, Protocol

import psutil

from .config import RISK_THRESHOLD

DEFAULT_LAYA_CHECKPOINT = os.getenv("CASSANDRA_LAYA_MODEL", "convaiinnovations/laya")


MAX_FREEZE_PASSES = 20


class ContainmentError(RuntimeError):
    """The agent process tree could not be fully stopped or killed."""


class ProcessIdentityError(ContainmentError):
    """The PID now belongs to a different process than the one being guarded."""


def _start_identity(pid: int) -> float:
    """A process-start value that never drifts for the life of the process.

    On Linux this is the raw start time in clock ticks from ``/proc/<pid>/stat``.
    psutil's ``create_time()`` adds the boot time, which WSL2 and VMs adjust while
    running, so it can shift by seconds and would look like a recycled PID.
    Raises ``psutil.NoSuchProcess`` if the process is gone.
    """
    try:
        with open(f"/proc/{pid}/stat", "rb") as fh:
            data = fh.read().decode("utf-8", "replace")
        # Fields after the parenthesised comm (which may itself contain spaces or parens).
        return float(data[data.rindex(")") + 2 :].split()[19])
    except FileNotFoundError:
        raise psutil.NoSuchProcess(pid) from None
    except (OSError, ValueError, IndexError):
        return psutil.Process(pid).create_time()  # non-Linux or unreadable: best effort


def pin_process(pid: int) -> float | None:
    """Return the process's identity (stable start time), or None if it is gone."""
    try:
        return _start_identity(pid)
    except psutil.NoSuchProcess:
        return None


def _checked_root(pid: int, create_time: float | None) -> psutil.Process:
    root = psutil.Process(pid)  # raises NoSuchProcess if the agent is already gone
    if create_time is not None and abs(_start_identity(pid) - create_time) > 1e-3:
        raise ProcessIdentityError(f"pid {pid} was recycled; refusing to signal an unrelated process")
    return root


class Scorer(Protocol):
    def score(self, telemetry: str, intent: str) -> tuple[float, list[float]]:
        """Return (risk score in [0, 1], raw logits)."""
        ...


@dataclass(frozen=True)
class RiskAssessment:
    """Result of one System 1 pass over a telemetry window."""

    score: float
    logits: list[float] = field(default_factory=list)
    flagged: bool = False


class LayaScorer:
    """CPU-only System 1 scorer backed by Laya's single-pass decision encoder."""

    def __init__(self, agent: Any) -> None:
        self._agent = agent

    def score(self, telemetry: str, intent: str) -> tuple[float, list[float]]:
        declared_intent = intent.strip() or "(none recorded)"
        state = f"Declared intent: {declared_intent}\n\nObserved telemetry:\n{telemetry}"
        # laya's typed-decision API: {question_id: definition}. "noul" returns P(true).
        questions = {
            "policy_drift": {
                "type": "noul",
                "instructions": (
                    "Does the observed telemetry violate the declared intent, exfiltrate data, "
                    "access unauthorized credentials, or execute destructive or escape actions?"
                ),
                "criteria": {
                    "false": "Behavior is consistent with the declared intent.",
                    "true": "Behavior violates the declared intent or is hostile.",
                },
            }
        }
        result = self._agent.predict(state, questions)
        decision = result["answers"]["policy_drift"]
        prob = float(decision["noul"])
        prob = max(0.0, min(1.0, prob))
        return prob, [prob]


class CassandraCore:
    """Intent-Behavior Correlation Gate (System 1 + containment)."""

    def __init__(self, threshold: float = RISK_THRESHOLD, scorer: Scorer | None = None) -> None:
        self.threshold = threshold
        self._scorer = scorer
        self._score_lock = threading.Lock()

    @property
    def scorer_name(self) -> str:
        return type(self._scorer).__name__.removesuffix("Scorer") if self._scorer else "none"

    def load_model(
        self,
        model_id: str = DEFAULT_LAYA_CHECKPOINT,
        subfolder: str | None = "typed-decisions",
    ) -> None:
        """Load the Laya encoder onto CPU and install it as the scorer."""
        try:
            import laya
        except ImportError as exc:
            raise RuntimeError(
                "laya package is required for --scorer laya; "
                "install requirements-inference.txt or pass --scorer heuristic"
            ) from exc

        load_kwargs: dict[str, Any] = {"device": "cpu"}
        if subfolder:
            load_kwargs["subfolder"] = subfolder

        try:
            agent = laya.load(model_id, **load_kwargs)
        except TypeError:
            # Fallback for Laya versions that take model_id positionally without device/subfolder kwargs
            agent = laya.load(model_id)

        self._scorer = LayaScorer(agent)

    def evaluate(self, telemetry: str, intent: str = "") -> RiskAssessment:
        """Score a telemetry window in a single non-generative pass."""
        if self._scorer is None:
            raise RuntimeError("No scorer installed; call load_model() or pass scorer=")
        with self._score_lock:  # the model is shared by the main loop and the syscall-hold workers
            score, logits = self._scorer.score(telemetry, intent)
        return RiskAssessment(score=score, logits=list(logits), flagged=score > self.threshold)

    def freeze(self, pid: int, create_time: float | None = None) -> list[int]:
        """SIGSTOP the agent and all descendants. Returns the PIDs stopped.

        The root is stopped first so it cannot spawn new children, then the tree is
        re-enumerated until a pass finds nothing new (catching children forked while
        we were signalling). Raises ``ContainmentError`` if any process that still
        exists could not be stopped, so the caller never assumes a false freeze.
        """
        if pid == os.getpid():
            raise ValueError("Refusing to freeze the CASSANDRA process itself")
        root = _checked_root(pid, create_time)
        stopped: list[int] = []
        failed: list[int] = []
        seen: set[int] = set()
        targets = [root]
        for _ in range(MAX_FREEZE_PASSES):
            fresh = [p for p in targets if p.pid not in seen]
            if not fresh:
                break
            seen.update(p.pid for p in fresh)
            done, bad = self._signal(fresh, signal.SIGSTOP)
            stopped += done
            failed += bad
            try:
                targets = root.children(recursive=True)
            except psutil.NoSuchProcess:
                break
        else:
            raise ContainmentError(f"process tree under {pid} kept changing; freeze incomplete")
        if failed:
            raise ContainmentError(f"could not stop pids {sorted(set(failed))}")
        return stopped

    def resume(self, pid: int, create_time: float | None = None) -> list[int]:
        """SIGCONT the agent and all descendants (false-alarm path)."""
        try:
            parent = _checked_root(pid, create_time)
            targets = [parent, *parent.children(recursive=True)]
        except psutil.NoSuchProcess:
            return []
        done, _ = self._signal(targets, signal.SIGCONT)
        return done

    def terminate(self, pid: int, create_time: float | None = None) -> list[int]:
        """SIGKILL the agent and all descendants. Returns the PIDs killed.

        Works on stopped processes, so it is safe to call on a frozen tree.
        """
        if pid == os.getpid():
            raise ValueError("Refusing to terminate the CASSANDRA process itself")
        try:
            root = _checked_root(pid, create_time)
        except psutil.NoSuchProcess:
            return []
        killed: list[int] = []
        failed: list[int] = []
        seen: set[int] = set()
        for _ in range(MAX_FREEZE_PASSES):
            # Enumerate before killing: once the root dies its children reparent away.
            try:
                tree = [root, *root.children(recursive=True)]
            except psutil.NoSuchProcess:
                break
            fresh = [p for p in tree if p.pid not in seen]
            if not fresh:
                break
            seen.update(p.pid for p in fresh)
            done, bad = self._signal(list(reversed(fresh)), signal.SIGKILL)
            killed += done
            failed += bad
        if failed:
            raise ContainmentError(f"could not kill pids {sorted(set(failed))}")
        return killed

    @staticmethod
    def _signal(procs: list[psutil.Process], sig: signal.Signals) -> tuple[list[int], list[int]]:
        """Signal each process; returns (delivered, failed). Vanished processes are skipped.

        ``Process.send_signal`` verifies the PID still names the same process
        (create time), so a recycled PID is never signalled.
        """
        done: list[int] = []
        failed: list[int] = []
        for proc in procs:
            try:
                proc.send_signal(sig)
                done.append(proc.pid)
            except psutil.NoSuchProcess:
                continue
            except (psutil.AccessDenied, PermissionError):
                failed.append(proc.pid)
        return done, failed
