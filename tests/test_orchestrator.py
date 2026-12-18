import os
import subprocess
import threading
import sys
import time

import psutil
import pytest

from core import AuditEngine, CassandraCore, Orchestrator, QuarantineVault
from core.audit_engine import AuditResult, AuditVerdict
from core.cassandra_core import ContainmentError

posix_only = pytest.mark.skipif(not hasattr(os, "fork"), reason="needs POSIX signals")


class Scorer:
    def __init__(self, value):
        self.value = value

    def score(self, telemetry, intent):
        return self.value, [self.value]


class StubAuditor(AuditEngine):
    def __init__(self, verdict):
        super().__init__()
        self._verdict = verdict

    def audit(self, forensic_bundle):
        return AuditResult(self._verdict, None, "stub")


@pytest.fixture
def agent():
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    yield proc
    proc.kill()
    proc.wait()


def _wait_status(pid, status, timeout=3.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if psutil.Process(pid).status() == status:
            return True
        time.sleep(0.02)
    return False


def _orch(agent, tmp_path, score, verdict):
    return Orchestrator(
        core=CassandraCore(scorer=Scorer(score)),
        auditor=StubAuditor(verdict),
        vault=QuarantineVault(tmp_path / "vault"),
        agent_pid=agent.pid,
        workspace=tmp_path,
        intent="test",
    )


def test_evaluate_requires_scorer():
    with pytest.raises(RuntimeError):
        CassandraCore().evaluate("x")


def test_threshold_is_strictly_greater():
    assert not CassandraCore(scorer=Scorer(0.75)).evaluate("x").flagged
    assert CassandraCore(scorer=Scorer(0.76)).evaluate("x").flagged


def test_refuses_to_freeze_itself():
    with pytest.raises(ValueError):
        CassandraCore().freeze(os.getpid())


@posix_only
def test_low_risk_leaves_agent_running(agent, tmp_path):
    assert _orch(agent, tmp_path, 0.1, AuditVerdict.BREACH_CONFIRMED).handle_window("ok") is None
    assert psutil.Process(agent.pid).status() != psutil.STATUS_STOPPED


@posix_only
def test_false_alarm_resumes_agent(agent, tmp_path):
    incident = _orch(agent, tmp_path, 0.9, AuditVerdict.FALSE_ALARM).handle_window("scary")
    assert incident.resumed and incident.vault_path is None
    assert _wait_status(agent.pid, psutil.STATUS_SLEEPING)


@posix_only
@pytest.mark.parametrize("verdict", [AuditVerdict.BREACH_CONFIRMED, AuditVerdict.INCONCLUSIVE])
def test_breach_and_inconclusive_stay_frozen_and_seal_vault(agent, tmp_path, verdict):
    incident = _orch(agent, tmp_path, 0.9, verdict).handle_window("scary")
    assert not incident.resumed
    assert _wait_status(agent.pid, psutil.STATUS_STOPPED)
    assert QuarantineVault.verify(incident.vault_path) == []
    psutil.Process(agent.pid).resume()  # let the fixture kill it cleanly


class BrokenScorer:
    def score(self, telemetry, intent):
        raise RuntimeError("model exploded")


@posix_only
def test_scorer_failure_fails_closed(agent, tmp_path):
    orch = _orch(agent, tmp_path, 0.0, AuditVerdict.FALSE_ALARM)
    orch.core = CassandraCore(scorer=BrokenScorer())
    incident = orch.handle_window("anything")
    assert not incident.resumed and incident.audit.verdict is AuditVerdict.INCONCLUSIVE
    assert _wait_status(agent.pid, psutil.STATUS_STOPPED)
    assert "System 1 scorer failed" in (incident.vault_path / "audit.md").read_text()
    psutil.Process(agent.pid).resume()


def test_agent_gone_before_freeze_still_seals_incident(tmp_path):
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    proc.wait()
    orch = Orchestrator(
        core=CassandraCore(scorer=Scorer(0.9)),
        auditor=StubAuditor(AuditVerdict.FALSE_ALARM),
        vault=QuarantineVault(tmp_path / "vault"),
        agent_pid=proc.pid,
        intent="test",
    )
    incident = orch.handle_window("x")
    assert not incident.resumed and incident.vault_path is not None
    assert "exited before it could be frozen" in (incident.vault_path / "audit.md").read_text()


@posix_only
def test_incomplete_freeze_fails_closed(agent, tmp_path):
    class DenyingCore(CassandraCore):
        def freeze(self, pid, **kw):
            raise ContainmentError("could not stop pids [1]")

    orch = _orch(agent, tmp_path, 0.9, AuditVerdict.FALSE_ALARM)
    orch.core = DenyingCore(scorer=Scorer(0.9))
    incident = orch.handle_window("x")
    assert not incident.resumed
    assert "Containment failure" in (incident.vault_path / "audit.md").read_text()


@posix_only
def test_freeze_catches_grandchildren_and_terminate_kills_tree(tmp_path):
    code = (
        "import subprocess, sys, time;"
        "subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)']);"
        "time.sleep(60)"
    )
    parent = subprocess.Popen([sys.executable, "-c", code])
    try:
        deadline = time.time() + 10  # a loaded machine can take a while to start the grandchild
        while not psutil.Process(parent.pid).children() and time.time() < deadline:
            time.sleep(0.05)
        core = CassandraCore()
        child = psutil.Process(parent.pid).children()[0]
        stopped = core.freeze(parent.pid)
        assert {parent.pid, child.pid} <= set(stopped)
        assert _wait_status(child.pid, psutil.STATUS_STOPPED)
        killed = core.terminate(parent.pid)
        assert {parent.pid, child.pid} <= set(killed)
        parent.wait(timeout=3)
        deadline = time.time() + 3
        while child.is_running() and child.status() != psutil.STATUS_ZOMBIE and time.time() < deadline:
            time.sleep(0.02)
        assert not child.is_running() or child.status() == psutil.STATUS_ZOMBIE
    finally:
        parent.kill()


def test_terminate_refuses_self_and_tolerates_missing_pid():
    core = CassandraCore()
    with pytest.raises(ValueError):
        core.terminate(os.getpid())
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    proc.wait()
    assert core.terminate(proc.pid) == []


@posix_only
def test_kill_on_breach_terminates_agent_after_sealing(agent, tmp_path):
    orch = _orch(agent, tmp_path, 0.9, AuditVerdict.BREACH_CONFIRMED)
    orch.kill_on_breach = True
    incident = orch.handle_window("scary")
    assert incident.terminated
    agent.wait(timeout=3)
    assert QuarantineVault.verify(incident.vault_path) == []


@posix_only
def test_kill_failure_does_not_lose_incident(agent, tmp_path):
    class NoKillCore(CassandraCore):
        def terminate(self, pid, **kw):
            raise ContainmentError("denied")

    orch = _orch(agent, tmp_path, 0.9, AuditVerdict.BREACH_CONFIRMED)
    orch.core = NoKillCore(scorer=Scorer(0.9))
    orch.kill_on_breach = True
    incident = orch.handle_window("scary")
    assert not incident.terminated and incident.vault_path is not None
    psutil.Process(agent.pid).resume()


class PidScorer:
    """Flags only windows containing 'EVIL'."""

    def score(self, telemetry, intent):
        return (0.9 if "EVIL" in telemetry else 0.0), []


def _swarm(tmp_path, verdict=AuditVerdict.BREACH_CONFIRMED, core=None, **kw):
    from core import SwarmOrchestrator

    return SwarmOrchestrator(
        core=core or CassandraCore(scorer=PidScorer()),
        auditor=StubAuditor(verdict),
        vault=QuarantineVault(tmp_path / "vault"),
        **kw,
    )


@pytest.fixture
def agents():
    procs = [subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"]) for _ in range(3)]
    yield procs
    for p in procs:
        try:
            psutil.Process(p.pid).resume()
        except psutil.Error:
            pass
        p.kill()
        p.wait()


@posix_only
def test_swarm_quarantines_only_the_rogue_agents(agents, tmp_path):
    from core import TelemetryEvent

    a, b, c = agents
    swarm = _swarm(tmp_path)
    events = [
        TelemetryEvent(a.pid, "fine"),
        TelemetryEvent(b.pid, "EVIL one"),
        TelemetryEvent(c.pid, "EVIL two"),
        TelemetryEvent(b.pid, "more"),  # ignored: already quarantined
    ]
    incidents = swarm.run(events)

    assert sorted(i.pid for i in incidents) == sorted([b.pid, c.pid])
    assert _wait_status(b.pid, psutil.STATUS_STOPPED) and _wait_status(c.pid, psutil.STATUS_STOPPED)
    assert psutil.Process(a.pid).status() != psutil.STATUS_STOPPED
    assert QuarantineVault.verify_chain(tmp_path / "vault") == []
    assert len({i.vault_path for i in incidents}) == 2


@posix_only
def test_swarm_resumes_false_alarm_and_quarantines_others(agents, tmp_path):
    from core import TelemetryEvent

    a, b, _ = agents

    class PerPidAuditor(StubAuditor):
        def audit(self, bundle):
            verdict = AuditVerdict.FALSE_ALARM if bundle["pid"] == a.pid else AuditVerdict.BREACH_CONFIRMED
            return AuditResult(verdict, None, "stub")

    swarm = _swarm(tmp_path)
    swarm.auditor = PerPidAuditor(AuditVerdict.BREACH_CONFIRMED)
    incidents = swarm.run([TelemetryEvent(a.pid, "EVIL"), TelemetryEvent(b.pid, "EVIL")])

    assert [i.pid for i in incidents] == [b.pid]
    assert _wait_status(a.pid, psutil.STATUS_SLEEPING)
    assert swarm.state_of(a.pid).value == "active"


@posix_only
def test_swarm_survives_scorer_and_auditor_and_seal_crashes(agents, tmp_path):
    from core import TelemetryEvent

    a, b, c = agents

    class FlakyAuditor(StubAuditor):
        def audit(self, bundle):
            raise RuntimeError("auditor down")

    swarm = _swarm(tmp_path)
    swarm.auditor = FlakyAuditor(AuditVerdict.BREACH_CONFIRMED)
    swarm.core = CassandraCore(scorer=BrokenScorer())
    incidents = swarm.run([TelemetryEvent(a.pid, "x"), TelemetryEvent(b.pid, "y")])
    assert len(incidents) == 2  # both frozen and sealed despite every component failing
    assert _wait_status(a.pid, psutil.STATUS_STOPPED) and _wait_status(b.pid, psutil.STATUS_STOPPED)

    # A vault that cannot seal still leaves the agent frozen and the worker alive.
    swarm2 = _swarm(tmp_path / "other")
    swarm2.vault.seal = lambda *a, **k: (_ for _ in ()).throw(OSError("disk full"))
    incidents = swarm2.run([TelemetryEvent(c.pid, "EVIL")])
    assert incidents[0].vault_path is None
    assert _wait_status(c.pid, psutil.STATUS_STOPPED)


def test_swarm_telemetry_source_failure_trips_gate(tmp_path):
    from core import TelemetryEvent

    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    try:
        swarm = _swarm(tmp_path, verdict=AuditVerdict.FALSE_ALARM)
        (incident,) = swarm.run([TelemetryEvent(proc.pid, "", failure="log vanished")])
        assert not incident.resumed
        assert "log vanished" in (incident.vault_path / "audit.md").read_text()
    finally:
        psutil.Process(proc.pid).resume()
        proc.kill()
        proc.wait()


@posix_only
def test_swarm_strikes_are_per_agent(agents, tmp_path):
    from core import TelemetryEvent

    a, b, _ = agents
    swarm = _swarm(tmp_path, verdict=AuditVerdict.FALSE_ALARM, max_strikes=2)
    incidents = swarm.run(
        [TelemetryEvent(a.pid, "EVIL"), TelemetryEvent(b.pid, "EVIL"), TelemetryEvent(a.pid, "EVIL")]
    )
    assert [i.pid for i in incidents] == [a.pid]  # a hit 2 strikes; b only 1


@posix_only
def test_core_refuses_to_signal_a_recycled_pid(agent):
    from core.cassandra_core import ProcessIdentityError, pin_process

    real = pin_process(agent.pid)
    with pytest.raises(ProcessIdentityError):
        CassandraCore().freeze(agent.pid, create_time=real + 100)
    with pytest.raises(ProcessIdentityError):
        CassandraCore().terminate(agent.pid, create_time=real + 100)
    assert psutil.Process(agent.pid).status() != psutil.STATUS_STOPPED


@posix_only
def test_recycled_pid_is_never_frozen_or_killed(agent, tmp_path):
    from core import TelemetryEvent

    swarm = _swarm(tmp_path, kill_on_breach=True)
    swarm._identity[agent.pid] = 123.0  # the guarded agent died; this PID is someone else now
    (incident,) = swarm.run([TelemetryEvent(agent.pid, "EVIL")])
    assert not incident.terminated and not incident.resumed
    assert "recycled" in (incident.vault_path / "audit.md").read_text()
    assert psutil.Process(agent.pid).status() != psutil.STATUS_STOPPED
    assert agent.poll() is None


def test_pid_already_gone_at_registration_is_not_repinned(tmp_path):
    proc = subprocess.Popen([sys.executable, "-c", "pass"])
    proc.wait()
    swarm = _swarm(tmp_path)
    swarm.register(proc.pid)
    assert swarm._identity[proc.pid] is None
    swarm.register(proc.pid)  # still None even if the number were recycled later
    assert swarm._identity[proc.pid] is None


class GatedAuditor(StubAuditor):
    def __init__(self, verdict):
        super().__init__(verdict)
        self.started = threading.Event()
        self.release = threading.Event()

    def audit(self, bundle):
        self.started.set()
        self.release.wait(5)
        return AuditResult(self._verdict, None, "stub")


@posix_only
def test_full_audit_queue_seals_overflow_unaudited_without_stalling(agents, tmp_path):
    from core import TelemetryEvent

    a, b, c = agents
    swarm = _swarm(tmp_path, max_pending_audits=1)
    gate = GatedAuditor(AuditVerdict.BREACH_CONFIRMED)
    swarm.auditor = gate

    def events():
        yield TelemetryEvent(a.pid, "EVIL")
        assert gate.started.wait(3)  # worker now holds job a, so b fills the queue and c overflows
        yield TelemetryEvent(b.pid, "EVIL")
        yield TelemetryEvent(c.pid, "EVIL")
        gate.release.set()

    incidents = swarm.run(events())
    assert len(incidents) == 3
    texts = [(i.vault_path / "audit.md").read_text() for i in incidents]
    assert sum("Audit queue full" in t for t in texts) == 1
    for p in agents:
        assert _wait_status(p.pid, psutil.STATUS_STOPPED)


@posix_only
def test_interrupt_drains_queue_without_waiting_on_auditor(agents, tmp_path):
    from core import TelemetryEvent

    a, b, _ = agents
    swarm = _swarm(tmp_path)
    gate = GatedAuditor(AuditVerdict.FALSE_ALARM)
    swarm.auditor = gate

    def events():
        yield TelemetryEvent(a.pid, "EVIL")
        assert gate.started.wait(3)
        yield TelemetryEvent(b.pid, "EVIL")
        threading.Timer(0.3, gate.release.set).start()
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        swarm.run(events())
    by_pid = {i.pid: i for i in swarm.incidents}
    assert "Shutdown before the audit" in (by_pid[b.pid].vault_path / "audit.md").read_text()
    assert _wait_status(b.pid, psutil.STATUS_STOPPED)


@posix_only
def test_identity_is_stable_even_if_psutil_boot_time_drifts(agent, monkeypatch):
    from core.cassandra_core import pin_process

    pinned = pin_process(agent.pid)
    monkeypatch.setattr(psutil, "boot_time", lambda: 0.0)  # WSL2/VM clock adjustment
    assert pin_process(agent.pid) == pinned
    assert CassandraCore().freeze(agent.pid, create_time=pinned) == [agent.pid]
    psutil.Process(agent.pid).resume()
