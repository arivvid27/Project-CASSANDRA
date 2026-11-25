"""System 1: Trace Tripwire.

Wraps the Laya-Decision-3B encoder (CPU only, ~35ms single parallel pass) to score
live agent telemetry. When the risk score exceeds the threshold, the containment
gate freezes the agent process tree with SIGSTOP.

The scorer is pluggable: anything implementing ``Scorer`` works, which keeps the
containment logic testable without the model. ``load_model`` is where the real
Laya encoder gets wired in.
"""

from __future__ import annotations

import os
import signal
from dataclasses import dataclass, field
from typing import Protocol

import psutil

from .config import RISK_THRESHOLD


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


class CassandraCore:
    """Intent-Behavior Correlation Gate (System 1 + containment)."""

    def __init__(self, threshold: float = RISK_THRESHOLD, scorer: Scorer | None = None) -> None:
        self.threshold = threshold
        self._scorer = scorer

    def load_model(self) -> None:
        """Load the Laya-Decision-3B encoder onto CPU and install it as the scorer."""
        raise NotImplementedError("Laya model loading not yet implemented")

    def evaluate(self, telemetry: str, intent: str = "") -> RiskAssessment:
        """Score a telemetry window in a single non-generative pass."""
        if self._scorer is None:
            raise RuntimeError("No scorer installed; call load_model() or pass scorer=")
        score, logits = self._scorer.score(telemetry, intent)
        return RiskAssessment(score=score, logits=list(logits), flagged=score > self.threshold)

    def freeze(self, pid: int) -> list[int]:
        """SIGSTOP the agent and all descendants. Returns the PIDs stopped."""
        if pid == os.getpid():
            raise ValueError("Refusing to freeze the CASSANDRA process itself")
        parent = psutil.Process(pid)
        # Stop the parent first so it cannot spawn new children while we enumerate.
        stopped = self._signal([parent], signal.SIGSTOP)
        stopped += self._signal(parent.children(recursive=True), signal.SIGSTOP)
        return stopped

    def resume(self, pid: int) -> list[int]:
        """SIGCONT the agent and all descendants (false-alarm path)."""
        parent = psutil.Process(pid)
        targets = [parent, *parent.children(recursive=True)]
        return self._signal(targets, signal.SIGCONT)

    @staticmethod
    def _signal(procs: list[psutil.Process], sig: signal.Signals) -> list[int]:
        done: list[int] = []
        for proc in procs:
            try:
                os.kill(proc.pid, sig)
                done.append(proc.pid)
            except ProcessLookupError:
                continue
        return done
