import os

import pytest

from core.discovery import Discovery, normalise_cgroup


def proc(pid, ppid, cmd, ct=100.0):
    return {"pid": pid, "ppid": ppid, "cmdline": cmd.split(), "create_time": ct}


class World:
    """A fake process table plus cgroup assignments."""

    def __init__(self):
        me = os.getpid()
        self.rows = [proc(1, 0, "/sbin/init"), proc(me, 1, "cassandra --auto-discover"), proc(me + 100000, me, "cassandra-ebpf")]
        self.cg = {}

    def add(self, pid, ppid, cmd, cg=None, ct=200.0):
        self.rows.append(proc(pid, ppid, cmd, ct))
        if cg:
            self.cg[pid] = cg

    def remove(self, pid):
        self.rows = [r for r in self.rows if r["pid"] != pid]

    def discovery(self, **kw):
        return Discovery(list_processes=lambda: list(self.rows), cgroup_of=self.cg.get, **kw)


def test_needs_a_matcher_and_valid_regexes():
    with pytest.raises(ValueError, match="needs --match-cmd"):
        Discovery()
    with pytest.raises(ValueError, match="regular expression"):
        Discovery(cmd_patterns=["("])


def test_command_match_finds_new_agents_once_and_reports_exits():
    w = World()
    d = w.discovery(cmd_patterns=[r"agent\.py"])
    assert d.scan() == ([], [])
    w.add(500, 1, "python /srv/agent.py --task x")
    w.add(501, 1, "python /srv/other.py")
    new, gone = d.scan()
    assert [t.pid for t in new] == [500] and new[0].by == "cmd" and "agent.py" in new[0].cmdline and not gone
    assert d.scan() == ([], [])  # already guarded
    w.remove(500)
    new, gone = d.scan()
    assert not new and [(g.pid, g.unit) for g in gone] == [(500, "pid:500")]
    w.add(500, 1, "python /srv/agent.py", ct=999.0)  # the pid came back as a new process
    assert [t.pid for t in d.scan()[0]] == [500]


def test_recycled_pid_is_reported_gone_then_new():
    w = World()
    d = w.discovery(cmd_patterns=["agent"])
    w.add(600, 1, "agent one", ct=300.0)
    d.scan()
    w.remove(600)
    w.add(600, 1, "agent two", ct=400.0)
    new, gone = d.scan()
    assert [g.pid for g in gone] == [600] and [t.pid for t in new] == [600]


def test_children_of_a_guarded_process_are_not_guarded_separately():
    w = World()
    d = w.discovery(cmd_patterns=["agent"])
    w.add(700, 1, "agent parent")
    w.add(701, 700, "agent worker")
    w.add(702, 701, "agent grandworker")
    assert [t.pid for t in d.scan()[0]] == [700]
    w.add(703, 700, "agent later child")
    assert d.scan() == ([], [])


def test_exclude_wins_and_self_family_is_never_guarded():
    w = World()
    d = w.discovery(cmd_patterns=["cassandra", "agent"], exclude_patterns=["--dry-run"])
    w.add(800, 1, "agent --dry-run")
    w.add(801, 1, "agent real")
    assert [t.pid for t in d.scan()[0]] == [801]  # not ourselves (matches "cassandra"), not our helper, not the excluded one


def test_pid_one_and_kernel_threads_are_skipped():
    w = World()
    w.rows.append({"pid": 2, "ppid": 0, "cmdline": [], "create_time": 1.0})
    d = w.discovery(cmd_patterns=[".*"])
    pids = {t.pid for t in d.scan()[0]}
    assert 1 not in pids and 2 not in pids and os.getpid() not in pids


def test_cgroup_match_guards_one_agent_per_cgroup_using_its_oldest_process():
    w = World()
    d = w.discovery(cgroup_prefixes=["/system.slice/agent-"])
    w.add(900, 1, "worker b", cg="/system.slice/agent-1.service", ct=500.0)
    w.add(901, 900, "worker a", cg="/system.slice/agent-1.service", ct=400.0)  # older = the init of the unit
    w.add(902, 1, "worker c", cg="/system.slice/agent-2.service", ct=450.0)
    w.add(903, 1, "unrelated", cg="/system.slice/ssh.service")
    new, _ = d.scan()
    assert sorted((t.pid, t.unit, t.by) for t in new) == [
        (901, "/system.slice/agent-1.service", "cgroup"), (902, "/system.slice/agent-2.service", "cgroup")]
    w.add(904, 901, "worker d", cg="/system.slice/agent-1.service")
    assert d.scan()[0] == []
    w.remove(901)  # the root dies: reported gone; the unit is guarded again through its remaining process
    new, gone = d.scan()
    assert [g.pid for g in gone] == [901] and [t.pid for t in new] == [904]  # the oldest remaining


def test_cgroup_paths_are_normalised_and_outside_namespace_paths_have_no_directory():
    assert normalise_cgroup("/a//b/./c/") == "/a/b/c"
    w = World()
    d = w.discovery(cgroup_prefixes=["/../.."])
    w.add(950, 1, "x", cg="/../../kubepods/pod1/ctr")
    (t,) = d.scan()[0]
    assert t.cgroup_dir is None  # cannot resolve under /sys/fs/cgroup from inside a private cgroup namespace


def test_scan_against_the_real_process_table():
    import subprocess, sys, time

    marker = "cassandra-discovery-test-marker"
    # started detached (reparented to init), the way a real agent is: our own children are never guarded
    subprocess.run(["sh", "-c", f"{sys.executable} -c 'import time; time.sleep(30)' {marker} >/dev/null 2>&1 &"], check=True)
    d = Discovery(cmd_patterns=[marker])
    deadline0 = time.time() + 5
    found0 = []
    while not found0 and time.time() < deadline0:
        found0 = d.scan()[0]
    assert len(found0) == 1, "agent not found"
    import psutil
    child = psutil.Process(found0[0].pid)
    try:
        child.kill()
        psutil.wait_procs([child], timeout=5)
        deadline = time.time() + 5
        gone = []
        while not gone and time.time() < deadline:
            gone = d.scan()[1]
        assert [g.pid for g in gone] == [child.pid]
    finally:
        try:
            child.kill()
        except psutil.NoSuchProcess:
            pass
