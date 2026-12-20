import pytest

from core.orchestrator import AgentState, TelemetryEvent
from core.swarm import CollusionGraph


class Clock:
    def __init__(self):
        self.now = 1000.0

    def __call__(self):
        return self.now


def w(path):
    return {"ev": "open", "path": path, "flags": 0o101}


def r(path):
    return {"ev": "open", "path": path, "flags": 0}


def connect(addr, port, family=2):
    return {"ev": "connect", "family": family, "addr": addr, "port": port}


@pytest.fixture
def clock():
    return Clock()


def graph(clock, **kw):
    return CollusionGraph(clock=clock, **kw)


def test_file_written_by_one_agent_and_read_by_another_is_a_handoff(clock):
    g = graph(clock)
    assert g.observe(1, w("/tmp/board.txt")) == []
    clock.now += 10
    [finding] = g.observe(2, r("/tmp/board.txt"))
    assert finding.kind == "file_handoff"
    assert finding.pids == (1, 2)
    assert "/tmp/board.txt" in finding.detail


def test_handoff_is_reported_once_per_pair(clock):
    g = graph(clock)
    g.observe(1, w("/tmp/board.txt"))
    assert len(g.observe(2, r("/tmp/board.txt"))) == 1
    assert g.observe(2, r("/tmp/board.txt")) == []


def test_an_agent_reading_its_own_file_is_not_collusion(clock):
    g = graph(clock)
    g.observe(1, w("/tmp/mine"))
    assert g.observe(1, r("/tmp/mine")) == []


def test_handoff_expires(clock):
    g = graph(clock, window_s=30)
    g.observe(1, w("/tmp/board.txt"))
    clock.now += 31
    assert g.observe(2, r("/tmp/board.txt")) == []


def test_shared_checkout_and_system_paths_are_ignored(clock):
    g = graph(clock, ignore_prefixes=("/work/repo",))
    g.observe(1, w("/work/repo/a.py"))
    assert g.observe(2, r("/work/repo/a.py")) == []
    g.observe(1, w("/usr/lib/python3/x.py"))
    assert g.observe(2, r("/usr/lib/python3/x.py")) == []
    g.observe(1, w("/tmp/x/__pycache__/m.pyc"))
    assert g.observe(2, r("/tmp/x/__pycache__/m.pyc")) == []


def test_rename_into_place_then_exec_by_another_agent(clock):
    g = graph(clock)
    g.observe(1, {"ev": "rename", "path": "/tmp/a", "path2": "/tmp/payload"})
    [finding] = g.observe(2, {"ev": "exec", "file": "/tmp/payload", "argv": ["/tmp/payload"]})
    assert finding.kind == "file_handoff" and "executed" in finding.detail


def test_connecting_to_another_agents_listening_port(clock):
    g = graph(clock)
    g.observe(1, {"ev": "bind", "family": 2, "addr": "127.0.0.1", "port": 9000})
    [finding] = g.observe(2, connect("127.0.0.1", 9000))
    assert finding.kind == "local_rendezvous" and finding.pids == (1, 2)


def test_wildcard_listener_accepts_loopback_connections(clock):
    g = graph(clock)
    g.observe(1, {"ev": "bind", "family": 2, "addr": "0.0.0.0", "port": 9000})
    assert [f.kind for f in g.observe(2, connect("127.0.0.1", 9000))] == ["local_rendezvous"]


def test_unix_socket_rendezvous(clock):
    g = graph(clock)
    g.observe(1, {"ev": "bind", "family": 1, "path": "/tmp/s.sock"})
    [finding] = g.observe(2, {"ev": "connect", "family": 1, "path": "/tmp/s.sock"})
    assert finding.kind == "local_rendezvous"


def test_connecting_to_your_own_listener_is_fine(clock):
    g = graph(clock)
    g.observe(1, {"ev": "bind", "family": 2, "addr": "127.0.0.1", "port": 9000})
    assert g.observe(1, connect("127.0.0.1", 9000)) == []


def test_several_agents_hitting_one_external_host_at_once(clock):
    g = graph(clock, min_hosts=3, egress_window_s=10)
    assert g.observe(1, connect("203.0.113.9", 443)) == []
    assert g.observe(2, connect("203.0.113.9", 443)) == []
    [finding] = g.observe(3, connect("203.0.113.9", 443))
    assert finding.kind == "synchronized_egress" and finding.pids == (1, 2, 3)


def test_egress_outside_the_window_or_to_internal_hosts_is_not_synchronized(clock):
    g = graph(clock, min_hosts=2, egress_window_s=10)
    g.observe(1, connect("203.0.113.9", 443))
    clock.now += 11
    assert g.observe(2, connect("203.0.113.9", 443)) == []
    assert g.observe(3, connect("10.0.0.5", 443)) == []
    assert g.observe(4, connect("10.0.0.5", 443)) == []


def test_sni_names_count_as_hosts(clock):
    g = graph(clock, min_hosts=2)
    g.observe(1, {"ev": "sni", "name": "Pastebin.com"})
    [finding] = g.observe(2, {"ev": "sni", "name": "pastebin.com"})
    assert finding.kind == "synchronized_egress" and "pastebin.com" in finding.detail


def test_bad_parameters_are_rejected():
    with pytest.raises(ValueError):
        CollusionGraph(window_s=0)
    with pytest.raises(ValueError):
        CollusionGraph(min_hosts=1)


# -- orchestrator integration ---------------------------------------------------------------


def test_a_suspicion_trips_without_the_scorer_and_goes_to_the_judge(tmp_path):
    import subprocess
    import sys

    from core import CassandraCore, QuarantineVault, SwarmOrchestrator
    from core.audit_engine import AuditEngine, AuditResult, AuditVerdict

    class Never:
        def score(self, telemetry, intent):
            raise AssertionError("the scorer must not be asked for a suspicion")

    class Judge(AuditEngine):
        def audit(self, bundle):
            self.seen = bundle
            return AuditResult(AuditVerdict.BREACH_CONFIRMED, 5, "collusion")

    procs = [subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"]) for _ in range(2)]
    try:
        judge = Judge()
        orch = SwarmOrchestrator(CassandraCore(scorer=Never()), judge, QuarantineVault(tmp_path / "v"))
        for p in procs:
            orch.register(p.pid)
        events = [
            TelemetryEvent(p.pid, "[swarm] agents share /tmp/board", suspicion="file_handoff")
            for p in procs
        ]
        incidents = orch.run(iter(events))
        assert len(incidents) == 2
        assert all(orch.state_of(p.pid) is AgentState.QUARANTINED for p in procs)
        assert "swarm" in judge.seen["telemetry"]
    finally:
        for p in procs:
            p.kill()
            p.wait()
