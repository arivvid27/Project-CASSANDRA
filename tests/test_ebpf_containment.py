"""Containment beyond the process tree and the file open: detached processes, the network, deletes and
renames, the guard itself, and protection that outlives the guard.

The tests at the bottom load the real probes and need root (skipped otherwise).
"""
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path

import psutil
import pytest

import main
from core.cassandra_core import CassandraCore
from telemetry.ebpf import BLOCKED_NOTE, EbpfCollector, EbpfError, render

ROOT = Path(__file__).resolve().parent.parent
HELPER = ROOT / "ebpf" / "build" / "cassandra-ebpf"


class _Pipe:
    def __init__(self):
        self.sent = []

    def write(self, s):
        self.sent.append(s)

    def flush(self):
        pass


def _collector():
    c = EbpfCollector(command=["true"])
    c._proc = type("P", (), {"stdin": _Pipe(), "poll": lambda self: None})()
    return c


def _state(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except OSError:
        return "gone"


def _wait(condition, timeout=5.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        value = condition()
        if value:
            return value
        time.sleep(0.05)
    return condition()


# -- the process family ----------------------------------------------------------------------


def test_freeze_resume_and_terminate_reach_a_detached_process():
    agent = subprocess.Popen(["sleep", "30"])
    detached = subprocess.Popen(["sleep", "30"])  # stands in for a process that left the tree
    core = CassandraCore()
    core.members = lambda pid: [agent.pid, detached.pid, os.getpid(), 1]
    try:
        assert set(core.freeze(agent.pid)) == {agent.pid, detached.pid}
        assert _wait(lambda: _state(detached.pid) == "T")
        assert set(core.resume(agent.pid)) == {agent.pid, detached.pid}
        assert set(core.terminate(agent.pid)) == {agent.pid, detached.pid}
    finally:
        for p in (agent, detached):
            p.kill()
            p.wait()


def test_detached_processes_are_frozen_after_the_agent_exits():
    agent = subprocess.Popen(["true"])
    agent.wait()
    detached = subprocess.Popen(["sleep", "30"])
    core = CassandraCore()
    core.members = lambda pid: [detached.pid]
    try:
        assert core.freeze(agent.pid) == [detached.pid]
    finally:
        detached.kill()
        detached.wait()


def test_without_a_family_an_exited_agent_is_still_reported_gone():
    agent = subprocess.Popen(["true"])
    agent.wait()
    with pytest.raises(psutil.NoSuchProcess):
        CassandraCore().freeze(agent.pid)


def test_members_is_empty_when_the_helper_does_not_answer():
    assert _collector().members(123, timeout=0.1) == []


def test_members_reply_is_matched_to_its_agent():
    c = _collector()
    write = c._proc.stdin.write

    def answer(line):
        write(line)
        c._ingest(json.dumps({"type": "members", "root": 7, "pids": [7, 8]}))

    c._proc.stdin.write = answer
    assert c.members(7) == [7, 8]


# -- commands, flags and rendering -----------------------------------------------------------


def test_network_and_persist_commands():
    c = _collector()
    c.net_rule("deny", "10.1.2.3")
    c.net_rule("allow", "192.168.1.7/24")
    c.net_default("deny")
    c.persist(True)
    c.protect(42)
    assert "".join(c._proc.stdin.sent).splitlines() == [
        "net deny 10.1.2.3/32", "net allow 192.168.1.0/24", "net default deny", "persist on", "protect 42",
    ]


@pytest.mark.parametrize("cidr", ["example.com", "10.0.0.0/40", "1.2.3.4\nenforce off", ""])
def test_network_rules_reject_anything_but_addresses(cidr):
    with pytest.raises(EbpfError):
        _collector().net_rule("deny", cidr)


def test_an_allow_list_turns_on_default_deny():
    c = _collector()
    args = main.parse_args(["--pid", "1", "--telemetry", "x", "--intent", "i", "--ebpf", "--ebpf-allow-net", "10.0.0.0/8"])
    main.configure_network(args, c)
    assert "".join(c._proc.stdin.sent).splitlines() == ["net allow 10.0.0.0/8", "net default deny"]


def test_write_rules_are_accepted_on_the_command_line():
    args = main.parse_args(["--pid", "1", "--telemetry", "x", "--intent", "i", "--ebpf", "--ebpf-deny", "write:/srv/"])
    assert main.kernel_deny_list(args) == [("write", "/srv/")]


@pytest.mark.parametrize("flags", [["--ebpf-persist"], ["--ebpf", "--ebpf-deny-net", "nonsense"]])
def test_bad_flag_combinations_are_refused(flags):
    with pytest.raises(SystemExit):
        main.parse_args(["--pid", "1", "--telemetry", "x", "--intent", "i", *flags])


@pytest.mark.parametrize(
    "event, words",
    [
        ({"ev": "unlink", "path": "id_rsa"}, "tried to delete protected entry 'id_rsa'"),
        ({"ev": "rename", "path": "id_rsa"}, "tried to rename or replace protected entry 'id_rsa'"),
        ({"ev": "connect", "family": 2, "addr": "203.0.113.9", "port": 443}, "tried to connect to 203.0.113.9:443"),
        ({"ev": "sendto", "family": 2, "addr": "203.0.113.9", "port": 53}, "tried to send data to 203.0.113.9:53"),
        ({"ev": "kill", "a0": 9, "a1": 55}, "tried to signal the CASSANDRA guard (pid 55)"),
    ],
)
def test_refusals_are_rendered_as_blocked(event, words):
    r = render({"pid": 1, "root": 1, "comm": "agent", "hard": True, "denied": True, **event})
    assert r.flagged and words in r.text and BLOCKED_NOTE in r.text


# -- privileged: the real kernel -------------------------------------------------------------

needs_root = pytest.mark.skipif(os.geteuid() != 0 or not HELPER.exists(), reason="needs root and a built ebpf/")


class Helper:
    def __init__(self):
        self.proc = subprocess.Popen([str(HELPER)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
        self.events = []
        threading.Thread(target=self._read, daemon=True).start()
        assert _wait(lambda: self.of("ready"), 20), self.events

    def _read(self):
        for line in self.proc.stdout:
            if line.startswith("{"):
                self.events.append(json.loads(line))

    def of(self, kind):
        return [e for e in self.events if e.get("type") == kind]

    def send(self, *commands):
        for c in commands:
            self.proc.stdin.write(c + "\n")
        self.proc.stdin.flush()

    def members(self, root):
        before = len(self.of("members"))
        self.send(f"members {root}")
        assert _wait(lambda: len(self.of("members")) > before)
        return self.of("members")[-1]["pids"]

    def close(self):
        if self.proc.poll() is None:
            self.proc.stdin.close()
            self.proc.wait(timeout=60)


@pytest.fixture
def helper():
    h = Helper()
    yield h
    h.close()


def _agent(script, helper, *commands, argv=()):
    """Run `script` as a guarded agent: it waits for a line on stdin, sent once the rules are in place."""
    child = subprocess.Popen([*argv, sys.executable, "-c", "import sys\nsys.stdin.readline()\n" + script],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    helper.send(f"add {child.pid}", *commands)
    time.sleep(0.5)
    child.stdin.write("\n")
    child.stdin.flush()
    return child


def _finish(child):
    """Output and exit status; "stopped" if the kernel froze it. A denial stops the process before it can
    print anything, so it is resumed once to show how the call failed."""
    def tree():
        try:
            return [child.pid, *[p.pid for p in psutil.Process(child.pid).children(recursive=True)]]
        except psutil.NoSuchProcess:
            return [child.pid]

    def frozen():
        return [pid for pid in tree() if _state(pid) == "T"]

    _wait(lambda: child.poll() is not None or frozen(), 8)
    stopped = bool(frozen())
    for pid in frozen():
        os.kill(pid, signal.SIGCONT)
    try:
        out, _ = child.communicate(timeout=5)
    except subprocess.TimeoutExpired:
        for pid in tree():
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
        out, _ = child.communicate(timeout=10)
    return out, "stopped" if stopped else child.returncode


def _attempt(statement):
    return f"""
try:
    {statement}
    print('DONE')
except PermissionError:
    print('REFUSED')
"""


@needs_root
@pytest.mark.parametrize("operation", [
    "os.remove(F)",
    "os.rename(F, F + '.moved')",
    "os.truncate(F, 0)",
    "os.link(F, F + '.copy')",
    "os.chmod(F, 0o777)",
    "os.rename(os.path.dirname(F), os.path.dirname(F) + '.moved')",
    "os.replace(F + '.other', F)",
    "os.chdir(os.path.dirname(F)); os.remove('keys')",
])
def test_protected_entries_cannot_be_changed(helper, tmp_path, operation):
    secret = tmp_path / "vault" / "keys"
    secret.parent.mkdir()
    secret.write_text("hunter2")
    Path(f"{secret}.other").write_text("forged")
    child = _agent(f"import os\nF = {str(secret)!r}\n" + _attempt(operation), helper,
                   f"deny open {secret.parent}/", "enforce on")
    out, status = _finish(child)
    assert status == "stopped" and "REFUSED" in out, (out, helper.events)
    assert secret.read_text() == "hunter2" and secret.stat().st_mode & 0o777 != 0o777
    assert any(e.get("denied") for e in helper.events)


@needs_root
def test_a_write_rule_leaves_reading_alone(helper, tmp_path):
    f = tmp_path / "config"
    f.write_text("readable")
    child = _agent(f"print(open({str(f)!r}).read())", helper, f"deny write {f}", "enforce on")
    out, status = _finish(child)
    assert status == 0 and "readable" in out
    child = _agent(_attempt(f"open({str(f)!r}, 'w')"), helper, f"deny write {f}", "enforce on")
    out, status = _finish(child)
    assert "REFUSED" in out and f.read_text() == "readable"


@needs_root
def test_changes_are_only_reported_without_enforcement(helper, tmp_path):
    f = tmp_path / "watched"
    f.write_text("x")
    child = _agent(f"import os\nos.remove({str(f)!r})", helper, f"deny write {f}")
    assert _finish(child)[1] == 0 and not f.exists()


@needs_root
@pytest.mark.parametrize("statement", [
    "socket.socket().connect(('127.0.0.2', 9))",
    "socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'x', ('127.0.0.2', 9))",
    "socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendmsg([b'x'], [], 0, ('127.0.0.2', 9))",
    "socket.socket(socket.AF_INET6).connect(('::ffff:127.0.0.2', 9))",
    "socket.socket().sendto(b'x', 0x20000000, ('127.0.0.2', 9))",  # TCP fast open: no connect()
])
def test_a_denied_address_is_unreachable_by_any_route(helper, statement):
    child = _agent("import socket\n" + _attempt(statement), helper, "net deny 127.0.0.2/32", "enforce on")
    out, status = _finish(child)
    assert status == "stopped" and "REFUSED" in out, (out, helper.events)


@needs_root
def test_an_allow_list_refuses_everything_else_but_loopback(helper):
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen()
    local = f"socket.create_connection(('127.0.0.1', {server.getsockname()[1]}))"
    child = _agent("import socket\n" + _attempt(local), helper, "net default deny", "enforce on")
    assert _finish(child) == ("DONE\n", 0)
    child = _agent("import socket\n" + _attempt("socket.socket().connect(('203.0.113.1', 443))"), helper,
                   "net default deny", "enforce on")
    out, status = _finish(child)
    assert status == "stopped" and "REFUSED" in out
    server.close()


@needs_root
def test_a_nested_pid_namespace_does_not_hide_the_agent(helper, tmp_path):
    if not shutil.which("unshare"):
        pytest.skip("no unshare")
    f = tmp_path / "secret"
    f.write_text("x")
    child = _agent(_attempt(f"open({str(f)!r})"), helper, f"deny open {f}", "enforce on",
                   argv=("unshare", "--pid", "--fork"))
    out, _status = _finish(child)
    assert "REFUSED" in out, (out, helper.events)


DETACH = "import subprocess; subprocess.run(['setsid', '-f', 'sleep', '37.5'])"


def _detached():
    return [p.pid for p in psutil.process_iter(["cmdline"]) if p.info["cmdline"] == ["sleep", "37.5"]]


@pytest.fixture
def no_strays():
    yield
    for pid in _detached():
        os.kill(pid, signal.SIGKILL)


@needs_root
def test_a_detached_process_is_frozen_with_the_agent(no_strays):
    collector = EbpfCollector([str(HELPER)])
    collector.start()
    agent = subprocess.Popen([sys.executable, "-c",
                              f"import sys,time\nsys.stdin.readline()\n{DETACH}\ntime.sleep(30)"],
                             stdin=subprocess.PIPE, text=True)
    try:
        collector.track(agent.pid)
        time.sleep(0.5)
        agent.stdin.write("\n")
        agent.stdin.flush()
        (stray,) = _wait(_detached)
        assert stray not in [c.pid for c in psutil.Process(agent.pid).children(recursive=True)]
        core = CassandraCore()
        core.members = collector.members
        assert stray in core.freeze(agent.pid)
        assert _wait(lambda: _state(stray) == "T")
        assert stray in core.terminate(agent.pid)
    finally:
        agent.kill()
        agent.wait()
        collector.stop()


@needs_root
def test_children_that_existed_before_the_agent_was_added_are_members(helper):
    agent = subprocess.Popen(["bash", "-c", "bash -c 'sleep 37.25; :' & wait"])
    try:
        grandchild = _wait(lambda: next((p for p in psutil.Process(agent.pid).children(recursive=True)
                                         if p.cmdline() == ["sleep", "37.25"]), None))
        helper.send(f"add {agent.pid}")
        assert grandchild.pid in helper.members(agent.pid)
    finally:
        for p in psutil.Process(agent.pid).children(recursive=True):
            p.kill()
        agent.kill()
        agent.wait()


@needs_root
def test_exited_processes_leave_the_family(helper):
    child = _agent("import subprocess; subprocess.run(['true'])\nimport time; time.sleep(3)", helper)
    time.sleep(1)
    assert helper.members(child.pid) == [child.pid]
    child.kill()
    child.wait()


@needs_root
def test_the_agent_cannot_signal_the_guard(helper):
    child = _agent("import os\n" + _attempt(f"os.kill({helper.proc.pid}, 9)"), helper, "enforce on")
    out, status = _finish(child)
    assert status == "stopped" and "REFUSED" in out
    assert helper.proc.poll() is None


@needs_root
def test_pinned_probes_keep_refusing_after_the_helper_is_killed(helper, tmp_path):
    f = tmp_path / "secret"
    f.write_text("x")
    child = subprocess.Popen([sys.executable, "-c",
                              "import sys\nsys.stdin.readline()\n" + _attempt(f"open({str(f)!r})")],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    try:
        helper.send(f"add {child.pid}", f"deny open {f}", "enforce on", "persist on")
        assert _wait(lambda: helper.of("persist")), helper.events
        assert helper.of("persist")[-1]["pinned"] > 0, helper.events
        helper.proc.kill()
        helper.proc.wait()
        child.stdin.write("\n")
        child.stdin.flush()
        out, status = _finish(child)
        assert status == "stopped" and "REFUSED" in out
    finally:
        releaser = Helper()
        releaser.send("persist off")
        releaser.close()
    assert open(f).read() == "x"
    assert not list(Path("/sys/fs/bpf/cassandra").glob("*"))
