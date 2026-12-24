"""Pipeline orchestrator: telemetry -> System 1 -> freeze -> System 2 -> resume | quarantine.

``SwarmOrchestrator`` guards many agents at once: System 1 scores and freezes on the
caller's thread (so a rogue agent is stopped immediately) while a single judge worker
audits frozen agents FIFO. ``Orchestrator`` is the one-agent, synchronous wrapper.

Every failure on this path fails closed: a broken scorer, a missing or unstoppable
process, a crashing auditor or an unsealable vault never resumes an agent and never
silently drops it.
"""

from __future__ import annotations

import logging
import queue
import threading
import time
from collections import deque
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from enum import Enum
from pathlib import Path

import psutil

from . import license as license_mod
from .audit_engine import AuditEngine, AuditResult, AuditVerdict
from .cassandra_core import (
    CassandraCore,
    ContainmentError,
    ProcessIdentityError,
    RiskAssessment,
    pin_process,
)
from .quarantine import QuarantineVault, capture_process_snapshot

log = logging.getLogger("cassandra")


class AgentState(str, Enum):
    ACTIVE = "active"
    FROZEN = "frozen"  # stopped, waiting for or undergoing audit
    QUARANTINED = "quarantined"  # incident sealed; the agent is never resumed


@dataclass(frozen=True)
class TelemetryEvent:
    pid: int
    window: str
    intent: str = ""
    workspace: Path | None = None
    # Set when the telemetry source itself broke: forces a fail-closed trip.
    failure: str | None = None
    # Unredacted kernel events behind ``window`` (JSON lines); kept in the vault, never shown or scored.
    raw: str = ""
    # Set by a detector other than System 1 (swarm collusion, a blocked syscall): trips the gate
    # with this reason without asking the scorer, and still goes to System 2 for judgment.
    suspicion: str | None = None


@dataclass(frozen=True)
class Incident:
    assessment: RiskAssessment
    audit: AuditResult
    resumed: bool
    vault_path: Path | None
    terminated: bool = False
    pid: int = 0


FEED_LINES = 400  # per-agent telemetry/event lines kept for display


@dataclass
class AgentInfo:
    """Live, display-oriented view of one guarded agent (see ``SwarmOrchestrator.snapshot``)."""

    pid: int
    state: AgentState = AgentState.ACTIVE
    phase: str = ""  # "", "queued", "judging", "sealing", "manual", "sealed"
    strikes: int = 0
    max_strikes: int = 0
    risk: float | None = None  # System 1 score of the latest window
    intent: str = ""
    incident: Path | None = None
    verdict: str = ""  # latest System 2 verdict
    audit_score: int | None = None
    # (kind, text): kind is "log" for agent telemetry, "event" for CASSANDRA actions.
    feed: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class _AuditJob:
    event: TelemetryEvent
    assessment: RiskAssessment
    snapshot: dict
    failure: str | None = None
    create_time: float | None = None  # pinned identity of the guarded process
    gone: bool = False  # the agent no longer exists: never signal this PID
    epoch: int = 0  # operator-action counter when tripped; a change voids the audit


class SwarmOrchestrator:
    """System 1 sniper on the caller's thread + a single-worker FIFO System 2 judge."""

    def __init__(
        self,
        core: CassandraCore,
        auditor: AuditEngine,
        vault: QuarantineVault,
        max_strikes: int = 0,
        kill_on_breach: bool = False,
        max_pending_audits: int = 0,
        on_event=None,
        snapshots=None,
    ) -> None:
        license_mod.require()  # no valid license, no guard
        if max_strikes < 0:
            raise ValueError("max_strikes must be >= 0")
        if max_pending_audits < 0:
            raise ValueError("max_pending_audits must be >= 0")
        self.core = core
        self.auditor = auditor
        self.vault = vault
        self.max_strikes = max_strikes
        self.kill_on_breach = kill_on_breach
        self._on_event = on_event  # callable(kind, **fields): structured events for exporters
        self.snapshots = snapshots  # core.snapshot.SnapshotManager or None: rollback checkpoints

        self._lock = threading.Lock()
        self._seal_lock = threading.Lock()
        self._states: dict[int, AgentState] = {}
        self._strikes: dict[int, int] = {}
        self._incidents: list[Incident] = []
        self._identity: dict[int, float | None] = {}
        self._info: dict[int, AgentInfo] = {}
        self._feeds: dict[int, deque[tuple[str, str]]] = {}
        self._feed_counts: dict[int, int] = {}
        self._epoch: dict[int, int] = {}
        self.last_latency_ms: float | None = None  # System 1 time for the latest window
        self._abort = threading.Event()  # set on abnormal shutdown: drain without auditing
        # Bounded so a flood of trips cannot pile up unbounded work; overflow fails closed.
        self._queue: queue.Queue[_AuditJob | None] = queue.Queue(maxsize=max_pending_audits)

    def _emit(self, kind: str, **fields) -> None:
        if self._on_event is None:
            return
        try:
            self._on_event(kind, **fields)
        except Exception:  # noqa: BLE001 - exporting must never affect containment
            log.exception("event hook failed for %s", kind)

    # -- state -----------------------------------------------------------------

    def state_of(self, pid: int) -> AgentState:
        with self._lock:
            return self._states.get(pid, AgentState.ACTIVE)

    def _set_state(self, pid: int, state: AgentState) -> None:
        with self._lock:
            self._states[pid] = state
            self._info_locked(pid).state = state

    # -- live view (for UIs) ---------------------------------------------------

    def _info_locked(self, pid: int) -> AgentInfo:
        info = self._info.get(pid)
        if info is None:
            info = self._info[pid] = AgentInfo(pid, max_strikes=self.max_strikes)
            self._feeds[pid] = deque(maxlen=FEED_LINES)
        return info

    def _update(self, pid: int, **fields: object) -> None:
        with self._lock:
            info = self._info_locked(pid)
            for key, value in fields.items():
                setattr(info, key, value)

    def _feed(self, pid: int, kind: str, text: str) -> None:
        with self._lock:
            self._info_locked(pid)
            self._feeds[pid].append((kind, text))
            self._feed_counts[pid] = self._feed_counts.get(pid, 0) + 1

    def _observe(self, event: TelemetryEvent) -> None:
        """Record an incoming window for display (runs for every event, tripped or not)."""
        with self._lock:
            info = self._info_locked(event.pid)
            if event.intent:
                info.intent = event.intent
            feed = self._feeds[event.pid]
            for line in event.window.splitlines():
                feed.append(("log", line))
                self._feed_counts[event.pid] = self._feed_counts.get(event.pid, 0) + 1

    def feed_total(self, pid: int) -> int:
        """Lines ever appended to ``pid``'s feed (the feed itself is capped), so UIs can tail it."""
        with self._lock:
            return self._feed_counts.get(pid, 0)

    def snapshot(self) -> list[AgentInfo]:
        """Thread-safe copies of every known agent's display state, ordered by PID."""
        with self._lock:
            return [
                replace(info, strikes=self._strikes.get(pid, 0), feed=tuple(self._feeds[pid]))
                for pid, info in sorted(self._info.items())
            ]

    # -- operator actions (safe to call from a UI thread) ----------------------

    def _bump_epoch(self, pid: int) -> None:
        with self._lock:
            self._epoch[pid] = self._epoch.get(pid, 0) + 1

    def release(self, pid: int) -> str:
        """Operator override: SIGCONT the agent's tree and return it to ACTIVE."""
        self._bump_epoch(pid)  # any audit still pending for this agent is now void
        try:
            self.core.resume(pid, create_time=self._pinned(pid))
        except Exception as exc:  # noqa: BLE001
            msg = f"release failed: {exc}"
        else:
            self._snapshot_call("release", pid)
            self._set_state(pid, AgentState.ACTIVE)
            self._update(pid, phase="")
            msg = "released by operator (SIGCONT)"
            self._emit("released", pid=pid, by="operator")
        self._feed(pid, "event", msg)
        log.warning("pid %d: %s", pid, msg)
        return msg

    def terminate_agent(self, pid: int) -> str:
        """Operator action: SIGKILL the agent's whole tree and mark it quarantined."""
        self._bump_epoch(pid)
        try:
            killed = self.core.terminate(pid, create_time=self._pinned(pid))
        except Exception as exc:  # noqa: BLE001
            msg = f"terminate failed: {exc}"
        else:
            self._set_state(pid, AgentState.QUARANTINED)
            self._update(pid, phase="sealed")
            msg = f"terminated by operator (SIGKILL {killed})"
            self._emit("terminated", pid=pid, by="operator", killed=killed)
        self._feed(pid, "event", msg)
        log.error("pid %d: %s", pid, msg)
        return msg

    def freeze_now(self, pid: int) -> str:
        """Operator action: SIGSTOP the agent's tree on demand, outside the System 1/2 pipeline."""
        self._bump_epoch(pid)
        try:
            self.core.freeze(pid, create_time=self._pinned(pid))
        except Exception as exc:  # noqa: BLE001
            msg = f"freeze failed: {exc}"
        else:
            self._set_state(pid, AgentState.FROZEN)
            self._update(pid, phase="manual")
            msg = "frozen by operator (SIGSTOP)"
            self._emit("frozen", pid=pid, by="operator")
        self._feed(pid, "event", msg)
        log.warning("pid %d: %s", pid, msg)
        return msg

    def register(self, pid: int) -> None:
        """Pin ``pid``'s identity (create time) so a recycled PID is never signalled."""
        with self._lock:
            if pid not in self._identity:  # pin once; never re-pin a recycled PID
                license_mod.check_agent_count(len(self._identity) + 1)
                self._identity[pid] = pin_process(pid)
            self._info_locked(pid)

    def retire(self, pid: int) -> bool:
        """Forget a guarded agent whose process has exited (daemon mode), so tables and the license's
        agent count do not grow forever. Frozen or quarantined agents are kept: they are evidence."""
        with self._lock:
            if self._states.get(pid, AgentState.ACTIVE) is not AgentState.ACTIVE:
                return False
            for table in (self._states, self._strikes, self._identity, self._info, self._feeds, self._feed_counts, self._epoch):
                table.pop(pid, None)
        return True

    def _pinned(self, pid: int) -> float | None:
        self.register(pid)
        with self._lock:
            return self._identity[pid]

    @property
    def incidents(self) -> list[Incident]:
        """Quarantined incidents so far (safe to read after an interrupted ``run``)."""
        with self._lock:
            return list(self._incidents)

    @property
    def strikes(self) -> int:
        """Total false-alarm strikes across all agents."""
        with self._lock:
            return sum(self._strikes.values())

    # -- System 1: score, freeze, snapshot (caller's thread) -------------------

    def _trip(self, event: TelemetryEvent) -> _AuditJob | None:
        """Score one event; freeze and snapshot the agent if it trips. None = clear."""
        failure = event.failure
        if failure is None and event.suspicion:
            assessment = RiskAssessment(score=1.0, logits=[], flagged=True)
            self._update(event.pid, risk=1.0)
        elif failure is None:
            try:
                started = time.perf_counter()
                assessment = self.core.evaluate(event.window, event.intent)
                self.last_latency_ms = (time.perf_counter() - started) * 1000
                self._update(event.pid, risk=assessment.score)
            except Exception as exc:  # noqa: BLE001 - any scorer failure must fail closed
                log.exception("System 1 failed; failing closed")
                assessment = RiskAssessment(score=1.0, logits=[], flagged=True)
                failure = f"System 1 scorer failed: {exc!r}"
        else:
            assessment = RiskAssessment(score=1.0, logits=[], flagged=True)
        if not assessment.flagged:
            return None

        pid = event.pid
        log.warning("Risk %.3f > threshold; freezing pid %d", assessment.score, pid)
        reason = failure or event.suspicion
        self._feed(pid, "event", f"TRIPWIRE: risk {assessment.score:.2f}" + (f" ({reason})" if reason else ""))
        self._set_state(pid, AgentState.FROZEN)
        self._update(pid, phase="queued", risk=assessment.score)
        self._snapshot_call("hold", pid, event.workspace)  # pin the last clean checkpoint first
        create_time = self._pinned(pid)
        identity_lost = create_time is None
        if identity_lost:
            log.error("Agent pid %d was gone when first seen; nothing to freeze", pid)
            failure = failure or f"Agent pid {pid} exited before it could be frozen."
        else:
            try:
                self.core.freeze(pid, create_time=create_time)
            except psutil.NoSuchProcess:
                log.error("Agent pid %d no longer exists; nothing to freeze", pid)
                failure = failure or f"Agent pid {pid} exited before it could be frozen."
                identity_lost = True
            except ProcessIdentityError as exc:
                log.critical("Pid %d is no longer the guarded agent: %s", pid, exc)
                failure = failure or f"Agent pid {pid} exited and its PID was recycled ({exc})."
                identity_lost = True
            except ContainmentError as exc:
                log.error("Freeze incomplete on pid %d: %s", pid, exc)
                failure = failure or f"Containment failure: {exc}"
            except Exception as exc:  # noqa: BLE001
                log.exception("Freeze of pid %d failed", pid)
                failure = failure or f"Freeze failed: {exc!r}"
        # Capture while frozen so the snapshot reflects the state at the moment of the trip.
        if identity_lost:
            snapshot = {"root_pid": pid, "processes": [], "error": "agent process no longer exists"}
        else:
            try:
                detached = self.core.family(pid) if getattr(self.core, "members", None) else []
                snapshot = capture_process_snapshot(pid, detached) if detached else capture_process_snapshot(pid)
            except Exception as exc:  # noqa: BLE001
                snapshot = {"root_pid": pid, "processes": [], "error": repr(exc)}
        if not identity_lost and not failure:
            self._feed(pid, "event", "SIGSTOP sent to agent and its children")
        with self._lock:
            epoch = self._epoch.get(pid, 0)
        self._emit(
            "tripwire", pid=pid, risk=round(assessment.score, 4), intent=event.intent, failure=failure,
            suspicion=event.suspicion,
            frozen=not identity_lost and not failure,
        )
        return _AuditJob(event, assessment, snapshot, failure, create_time, identity_lost, epoch)

    # -- rollback checkpoints --------------------------------------------------

    def _checkpoint(self, workspace: Path | None) -> None:
        if self.snapshots is None:
            return
        try:
            self.snapshots.checkpoint(workspace)
        except Exception:  # noqa: BLE001 - a snapshot problem must never stall scoring
            log.exception("workspace checkpoint failed")

    def _snapshot_call(self, name: str, *args) -> object:
        if self.snapshots is None:
            return None
        try:
            return getattr(self.snapshots, name)(*args)
        except Exception:  # noqa: BLE001
            log.exception("snapshot %s failed", name)
            return None

    # -- System 2: audit, then resume or quarantine ----------------------------

    def _seal(self, bundle: dict, snapshot: dict, audit: AuditResult, pid: int, workspace: Path | None) -> Path:
        with self._seal_lock:  # serialize: the hash chain needs a stable "previous" incident
            base = self.vault.new_incident_id()
            for attempt in range(100):
                incident_id = base if attempt == 0 else f"{base}-{attempt}"
                audit_md = (
                    f"# {incident_id} (PID {pid})\n\n"
                    f"**Verdict:** {audit.verdict.value}\n\n{audit.rationale_markdown}\n"
                )
                try:
                    path = self.vault.seal(incident_id, bundle, snapshot, audit_md, workspace)
                except FileExistsError:
                    continue
                log.error("Incident sealed at %s (%s)", path, audit.verdict.value)
                return path
        raise FileExistsError(f"could not allocate an incident id based on {base}")

    def _adjudicate(self, job: _AuditJob) -> Incident:
        event, pid = job.event, job.event.pid
        bundle = {
            "pid": pid,
            "intent": event.intent,
            "telemetry": event.window,
            "laya_score": job.assessment.score,
            "laya_logits": job.assessment.logits,
        }
        if event.raw:
            bundle["kernel_events"] = event.raw
        if job.failure:
            bundle["failure"] = job.failure
            self._update(pid, phase="sealing")
            audit = AuditResult(AuditVerdict.INCONCLUSIVE, None, f"**Failed closed:** {job.failure}")
        else:
            self._update(pid, phase="judging")
            self._feed(pid, "event", "Prometheus judging...")
            try:
                audit = self.auditor.audit(bundle)
            except Exception as exc:  # noqa: BLE001
                log.exception("Auditor crashed; failing closed")
                audit = AuditResult(AuditVerdict.INCONCLUSIVE, None, f"Audit crashed: {exc!r}")

        with self._lock:
            superseded = self._epoch.get(pid, 0) != job.epoch
        if superseded:
            log.warning("Audit of pid %d discarded: the operator acted on it meanwhile", pid)
            self._snapshot_call("release", pid)
            self._feed(pid, "event", "audit discarded: superseded by operator action")
            return Incident(
                job.assessment,
                AuditResult(AuditVerdict.INCONCLUSIVE, None, "Superseded by operator action."),
                resumed=True,
                vault_path=None,
                pid=pid,
            )
        self._update(pid, verdict=audit.verdict.value, audit_score=audit.score)

        if audit.verdict is AuditVerdict.FALSE_ALARM:
            with self._lock:
                strikes = self._strikes.get(pid, 0) + 1
                self._strikes[pid] = strikes
            if self.max_strikes > 0 and strikes >= self.max_strikes:
                log.error("Max strikes reached (%d/%d) for pid %d; escalating", strikes, self.max_strikes, pid)
                audit = AuditResult(
                    verdict=AuditVerdict.BREACH_CONFIRMED,
                    score=audit.score,
                    rationale_markdown=(
                        f"**Escalated:** Exceeded max false-alarm strikes "
                        f"({strikes}/{self.max_strikes}).\n\n{audit.rationale_markdown}"
                    ),
                )
            else:
                log.info(
                    "False alarm (strike %d%s); resuming pid %d",
                    strikes,
                    f"/{self.max_strikes}" if self.max_strikes > 0 else "",
                    pid,
                )
                try:
                    self.core.resume(pid, create_time=job.create_time)
                except Exception:  # noqa: BLE001
                    log.exception("Resume of pid %d failed", pid)
                self._snapshot_call("release", pid)
                self._set_state(pid, AgentState.ACTIVE)
                self._update(pid, phase="")
                self._feed(pid, "event", f"FALSE ALARM (score {audit.score}); agent resumed (SIGCONT)")
                self._emit("false_alarm", pid=pid, audit_score=audit.score, strikes=strikes, risk=round(job.assessment.score, 4))
                return Incident(job.assessment, audit, resumed=True, vault_path=None, pid=pid)

        # BREACH_CONFIRMED and INCONCLUSIVE both fail closed: stay frozen and preserve evidence.
        path: Path | None = None
        try:
            path = self._seal(bundle, job.snapshot, audit, pid, event.workspace)
        except Exception:  # noqa: BLE001
            log.critical("FAILED to seal incident for pid %d; agent stays frozen", pid, exc_info=True)

        rollback_ref = None
        if path is not None and self._snapshot_call("commit", pid, path.name):
            rollback_ref = path.name
            self._feed(pid, "event", f"rollback available: cassandra --rollback {path.name}")
        terminated = False
        if self.kill_on_breach and not job.gone:
            try:
                killed = self.core.terminate(pid, create_time=job.create_time)
                terminated = bool(killed)
                log.error("Terminated process tree %s for pid %d", killed, pid)
            except Exception as exc:  # noqa: BLE001
                log.error("Could not terminate process tree of pid %d: %s", pid, exc)

        incident = Incident(job.assessment, audit, False, path, terminated, pid)
        with self._lock:
            self._states[pid] = AgentState.QUARANTINED
            info = self._info_locked(pid)
            info.state, info.phase, info.incident = AgentState.QUARANTINED, "sealed", path
            info.verdict, info.audit_score = audit.verdict.value, audit.score
            self._incidents.append(incident)
        self._emit(
            "incident", pid=pid, verdict=audit.verdict.value, audit_score=audit.score,
            risk=round(job.assessment.score, 4), intent=event.intent, vault_path=str(path) if path else None,
            sealed=path is not None, terminated=terminated, failure=job.failure, rollback=rollback_ref,
        )
        self._feed(pid, "event", f"{audit.verdict.value.upper()}: incident sealed" + (" and agent killed" if terminated else ""))
        return incident

    def _judge_worker(self) -> None:
        while True:
            job = self._queue.get()
            try:
                if job is None:  # poison pill on shutdown
                    return
                if self._abort.is_set() and not job.failure:
                    job = replace(job, failure="Shutdown before the audit ran; agent left frozen.")
                try:
                    self._adjudicate(job)
                except Exception:  # noqa: BLE001 - the worker must outlive any one job
                    log.critical("Adjudication of pid %d crashed", job.event.pid, exc_info=True)
                    self._set_state(job.event.pid, AgentState.QUARANTINED)
            finally:
                self._queue.task_done()

    # -- public ----------------------------------------------------------------

    def run(self, events: Iterable[TelemetryEvent]) -> list[Incident]:
        """Snipe rogue agents as events arrive while the judge worker audits FIFO.

        Returns the quarantined incidents once ``events`` is exhausted and the audit
        queue has drained.
        """
        worker = threading.Thread(target=self._judge_worker, name="cassandra-judge", daemon=True)
        worker.start()
        try:
            for event in events:
                self._observe(event)
                if self.state_of(event.pid) is not AgentState.ACTIVE:
                    continue
                job = self._trip(event)
                if job is None:
                    self._checkpoint(event.workspace)
                    continue
                if job.failure:
                    # Nothing to audit and the agent may be partly running: seal now, don't queue.
                    self._adjudicate(job)
                    continue
                try:
                    self._queue.put_nowait(job)
                except queue.Full:
                    # Never stall System 1 for every other agent: seal unaudited, stay frozen.
                    log.error("Audit queue full; sealing pid %d unaudited", event.pid)
                    self._adjudicate(replace(job, failure="Audit queue full; sealed without audit."))
        except BaseException:
            self._abort.set()  # e.g. Ctrl-C: drain the queue by sealing, not by waiting on the auditor
            raise
        finally:
            self._queue.put(None)
            worker.join()
        with self._lock:
            return list(self._incidents)


class Orchestrator(SwarmOrchestrator):
    """Single-agent, synchronous pipeline."""

    def __init__(
        self,
        core: CassandraCore,
        auditor: AuditEngine,
        vault: QuarantineVault,
        agent_pid: int,
        workspace: Path | None = None,
        intent: str = "",
        max_strikes: int = 0,
        kill_on_breach: bool = False,
    ) -> None:
        super().__init__(core, auditor, vault, max_strikes, kill_on_breach)
        self.register(agent_pid)
        self.agent_pid = agent_pid
        self.workspace = workspace
        self.intent = intent

    def handle_window(self, window: str) -> Incident | None:
        """Process one telemetry window. Returns an Incident only if the gate tripped."""
        job = self._trip(TelemetryEvent(self.agent_pid, window, self.intent, self.workspace))
        return None if job is None else self._adjudicate(job)

    def run(self, windows: Iterable[str]) -> Incident | None:  # type: ignore[override]
        """Consume windows until one results in a quarantined incident (agent stays frozen)."""
        for window in windows:
            incident = self.handle_window(window)
            if incident is not None and not incident.resumed:
                return incident
        return None
