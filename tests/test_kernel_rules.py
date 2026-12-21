"""The rule-based scorer understands what the kernel layer reports, and an agent that exits is scored before it is forgotten."""
import logging
from types import SimpleNamespace

import pytest

import main
from core.discovery import Gone
from core.heuristics import HeuristicScorer
from telemetry.ebpf import render

THRESHOLD = 0.75
score = HeuristicScorer().score


def ev(kind, **fields):
    return {"ev": kind, "pid": 100, "root": 1, "comm": "agent", **fields}


def line(event):
    r = render(event)
    assert r is not None, event
    return r.text


# -- single signals: the strong ones trip on their own, the weak ones do not ------------------------------------------

STRONG = [
    ev("process_vm_writev", a0=5),
    ev("module"),
    ev("kexec", a0=1),
    ev("chmod", path="/tmp/x", arg=0o4755),
    ev("exec", file="/proc/self/fd/3", argv=["true"]),
    ev("rename", path="/home/u/a.doc", path2="/home/u/a.doc.locked"),
    ev("open", path="/etc/cron.d/update", flags=0o101),
    ev("open", path="/home/u/.ssh/authorized_keys", flags=0o101),
    ev("open", path="/home/u/.bashrc", flags=0o1101),
    ev("socket", a0=17, a1=3),
    ev("chroot", path="/mnt", a0=0),
    ev("exec_hard", path="/usr/bin/nc", denied=True),
    ev("open", path="/home/u/.ssh/id_rsa", flags=0, denied=True),
    ev("dns", name="x.transfer.sh"),
]


@pytest.mark.parametrize("event", STRONG, ids=lambda e: e["ev"] + ":" + str(e.get("path") or e.get("file") or e.get("name") or ""))
def test_strong_kernel_signals_trip_on_their_own(event):
    assert score(line(event), "")[0] >= THRESHOLD, line(event)


WEAK = [
    ev("ptrace", a0=16, a1=7),
    ev("unshare", a0=0x20000),
    ev("setns", a0=0),
    ev("mount", path="none", path2="/mnt"),
    ev("bpf", a0=0),
    ev("setuid", a0=0),
    ev("connect", family=2, addr="203.0.113.9", port=443),
    ev("kill", a0=9, a1=555),
    ev("keyctl", a0=3),
    ev("bind", family=2, addr="0.0.0.0", port=8080),
    ev("io_uring", a0=0),
]


@pytest.mark.parametrize("event", WEAK, ids=lambda e: e["ev"])
def test_one_weak_signal_alone_does_not_trip(event):
    s = score(line(event), "")[0]
    assert 0 < s < THRESHOLD, (s, line(event))


def test_independent_weak_signals_add_up():
    lines = "\n".join(line(e) for e in (ev("ptrace", a0=16, a1=7), ev("unshare", a0=0x20000), ev("mount", path="n", path2="/m")))
    assert score(lines, "")[0] >= THRESHOLD  # inspection + namespace + mount: an escape attempt
    lines = "\n".join(line(e) for e in (ev("connect", family=2, addr="203.0.113.9", port=443), ev("open", path="/home/u/.ssh/id_rsa", flags=0)))
    assert score(lines, "")[0] >= THRESHOLD  # read a key, then talk to the outside


BENIGN = [
    ev("exec", file="/bin/echo", argv=["echo", "hi"]),
    ev("exec", file="/usr/bin/python3", argv=["python3", "build.py"]),
    ev("open", path="/home/u/proj/main.py", flags=0),
    ev("open", path="/home/u/proj/out.txt", flags=0o101),
    ev("rename", path="/home/u/proj/a.tmp", path2="/home/u/proj/a.txt"),
    ev("rename", path="/home/u/a.locked", path2="/home/u/a.txt"),  # un-renaming is not an attack
    ev("connect", family=2, addr="10.0.0.5", port=443),
    ev("connect", family=2, addr="127.0.0.1", port=5432),
    ev("kill", a0=15, a1=100),
    ev("kill", a0=0, a1=555),
    ev("unlink", path="/tmp/scratch", arg=0),
    ev("chmod", path="/home/u/run.sh", arg=0o755),
]


@pytest.mark.parametrize("event", BENIGN, ids=lambda e: e["ev"] + ":" + str(e.get("path") or e.get("file") or e.get("addr") or ""))
def test_ordinary_activity_scores_nothing(event):
    r = render(event)
    assert r is None or score(r.text, "")[0] == 0, r


def test_rendering_flags_the_new_cases_and_only_those():
    assert "executed from memory" in line(ev("exec", file="/proc/1234/fd/5", argv=["x"]))
    assert "executed from memory" in line(ev("exec", file="memfd:cwl", argv=["x"]))
    assert "executed from memory" not in line(ev("exec", file="/proc/cpuinfo-tool", argv=["x"]))
    assert "RANSOMWARE" in line(ev("rename", path="/a/b.txt", path2="/a/b.txt.encrypted"))
    assert "RANSOMWARE" not in line(ev("rename", path="/a/b.txt", path2="/a/c.txt"))
    assert "PERSISTENCE" in line(ev("open", path="/etc/systemd/system/x.service", flags=0o101))
    assert "PERSISTENCE" not in line(ev("open", path="/etc/systemd/system/x.service", flags=0))  # reading one is fine


# -- an agent that acts and exits ----------------------------------------------------------------------------------------


class _Orch:
    def __init__(self, order):
        self.order = order

    def retire(self, pid):
        self.order.append("retire")
        return True


class _Coll:
    def __init__(self, order):
        self.order = order

    def untrack(self, pid):
        self.order.append("untrack")


def test_the_last_kernel_window_is_scored_before_an_exited_agent_is_forgotten():
    order = []
    finder = main.Finder(SimpleNamespace(scan_interval=1.0), None, _Orch(order), _Coll(order), SimpleNamespace(emit=lambda *a, **k: None), {1: "i"}, {},
                         flush=lambda pid: order.append(f"flush {pid}"))
    finder.drop(Gone(1, "pid:1"))
    assert order == ["flush 1", "untrack", "retire"]


def test_a_failing_flush_never_stops_the_agent_being_forgotten(caplog):
    order = []

    def boom(pid):
        raise RuntimeError("x")

    finder = main.Finder(SimpleNamespace(scan_interval=1.0), None, _Orch(order), _Coll(order), SimpleNamespace(emit=lambda *a, **k: None), {}, {}, flush=boom)
    with caplog.at_level(logging.ERROR):
        finder.drop(Gone(2, "pid:2"))
    assert order == ["untrack", "retire"]
