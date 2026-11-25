import os
import subprocess
import sys
import time

import psutil
import pytest

from core import AuditEngine, CassandraCore, Orchestrator, QuarantineVault
from core.audit_engine import AuditResult, AuditVerdict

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
