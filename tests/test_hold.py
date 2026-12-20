import errno
import json
import os
import platform
import struct
import sys
import time

import pytest

from core import hold

pytestmark = pytest.mark.skipif(
    platform.machine() not in hold.AUDIT_ARCH or not sys.platform.startswith("linux"), reason="x86-64/arm64 Linux only"
)


# -- the filter program ---------------------------------------------------------------------


def run_bpf(program: bytes, arch: int, nr: int) -> int:
    """A just-enough classic-BPF interpreter to check the seccomp verdicts."""
    insns = [struct.unpack_from("=HBBI", program, i) for i in range(0, len(program), 8)]
    acc, pc = 0, 0
    data = {0: nr, 4: arch}
    while True:
        code, jt, jf, k = insns[pc]
        pc += 1
        if code == 0x20:  # ld abs
            acc = data[k]
        elif code == 0x15:  # jeq
            pc += jt if acc == k else jf
        elif code == 0x35:  # jge
            pc += jt if acc >= k else jf
        elif code == 0x06:
            return k
        else:
            raise AssertionError(f"unexpected opcode {code:#x}")


@pytest.mark.parametrize("arch", ["x86_64", "aarch64"])
def test_filter_traps_only_the_chosen_syscalls_and_kills_foreign_abis(arch):
    program = hold.build_filter(("execve", "connect"), arch)
    native = hold.AUDIT_ARCH[arch]
    nrs = hold.SYSCALLS[arch]
    assert run_bpf(program, native, nrs["execve"]) == hold.SECCOMP_RET_USER_NOTIF
    assert run_bpf(program, native, nrs["connect"]) == hold.SECCOMP_RET_USER_NOTIF
    assert run_bpf(program, native, nrs["openat"]) == hold.SECCOMP_RET_ALLOW
    assert run_bpf(program, native, 1) == hold.SECCOMP_RET_ALLOW  # write
    other = hold.AUDIT_ARCH["aarch64" if arch == "x86_64" else "x86_64"]
    assert run_bpf(program, other, nrs["execve"]) == hold.SECCOMP_RET_KILL_PROCESS  # 32-bit/foreign ABI
    if arch == "x86_64":
        assert run_bpf(program, native, 0x40000000 | nrs["execve"]) == hold.SECCOMP_RET_KILL_PROCESS  # x32


def test_filter_needs_something_to_hold():
    with pytest.raises(hold.HoldError):
        hold.build_filter(("nonexistent",))


def test_open_can_be_added():
    arch = hold._arch()
    program = hold.build_filter(("execve", "openat"), arch)
    assert run_bpf(program, hold.AUDIT_ARCH[arch], hold.SYSCALLS[arch]["openat"]) == hold.SECCOMP_RET_USER_NOTIF


# -- what counts as risky -------------------------------------------------------------------


@pytest.mark.parametrize("ev,expected", [
    ({"ev": "exec", "file": "/usr/bin/curl", "argv": ["curl", "x"]}, True),
    ({"ev": "exec", "file": "/bin/bash", "argv": ["bash"]}, True),
    ({"ev": "exec", "file": "/usr/bin/python3", "argv": ["python3", "-c", "x"]}, True),
    ({"ev": "exec", "file": "/usr/bin/python3", "argv": ["python3", "app.py"]}, False),
    ({"ev": "exec", "file": "/tmp/payload", "argv": ["payload"]}, True),
    ({"ev": "exec", "file": "/usr/bin/git", "argv": ["git", "status"]}, False),
    ({"ev": "connect", "family": 2, "addr": "203.0.113.9", "port": 443}, True),
    ({"ev": "connect", "family": 2, "addr": "127.0.0.1", "port": 8080}, False),
    ({"ev": "connect", "family": 2, "addr": "10.1.2.3", "port": 5432}, False),
    ({"ev": "connect", "family": 1, "path": "/run/x.sock"}, False),
    ({"ev": "open", "path": "/home/u/.ssh/id_rsa", "flags": 0}, True),
    ({"ev": "open", "path": "/work/app/main.py", "flags": 0}, False),
])
def test_risky(ev, expected):
    assert hold.risky(ev) is expected


# -- the real thing: a kernel-parked syscall ------------------------------------------------

AGENT = r"""
import json, os, socket, subprocess, sys
out = {}
def attempt(name, fn):
    try:
        fn(); out[name] = "ok"
    except OSError as e:
        out[name] = e.errno
attempt("echo", lambda: subprocess.run(["/bin/echo", "hi"], capture_output=True, check=True))
attempt("shell", lambda: subprocess.run(["/bin/sh", "-c", "echo hi"], capture_output=True, check=True))
def conn():
    s = socket.socket(); s.settimeout(0.5)
    err = s.connect_ex(("203.0.113.9", 81)); s.close()
    if err: raise OSError(err, "x")
attempt("external", conn)
def conn_local():
    s = socket.socket(); s.settimeout(0.5)
    err = s.connect_ex(("127.0.0.1", 1)); s.close()
    if err: raise OSError(err, "x")
attempt("local", conn_local)
attempt("secret", lambda: open(os.environ["SECRET_PATH"]).close())
open(sys.argv[1], "w").write(json.dumps(out))
"""


def run_held(tmp_path, decide, hold_syscalls=hold.DEFAULT_HOLD, **supervise):
    result = tmp_path / "result.json"
    env = dict(os.environ, SECRET_PATH=str(tmp_path / ".ssh" / "id_rsa"))
    try:
        agent = hold.launch([sys.executable, "-c", AGENT, str(result)], env=env, syscalls=hold_syscalls)
    except hold.HoldError as exc:
        pytest.skip(f"seccomp user notification unavailable here: {exc}")
    blocked = []
    sup = agent.supervise(decide, on_block=lambda ev, line, score, reason: blocked.append((ev, line, reason)), **supervise)
    try:
        agent.go()
        deadline = time.time() + 20
        while agent.poll() is None and time.time() < deadline:
            time.sleep(0.02)
        assert agent.exit_status == 0, f"agent exit status {agent.exit_status}"
        return json.loads(result.read_text()), blocked, sup
    finally:
        agent.stop()


def test_a_flagged_call_is_refused_before_it_runs_and_ordinary_ones_are_untouched(tmp_path):
    seen = []

    def decide(ev, line):
        seen.append(ev["ev"])
        return False, 0.99  # System 1 flags everything it is asked about

    out, blocked, sup = run_held(tmp_path, decide)
    assert out["echo"] == "ok"  # not risky: let through without asking anyone
    assert out["local"] != errno.EPERM  # loopback is not risky: the connect really ran (and was refused by the host)
    assert out["shell"] == errno.EPERM  # parked, scored, refused: the shell never started
    assert out["external"] == errno.EPERM  # the connect never left the process
    assert set(seen) == {"exec", "connect"}
    assert {ev["ev"] for ev, _l, _r in blocked} == {"exec", "connect"}
    assert any("/bin/sh" in line or "sh -c" in line for _e, line, _r in blocked)
    assert sup.counts["denied"] == 2 and sup.counts["passed"] >= 2


def test_a_clean_score_lets_the_call_through(tmp_path):
    out, blocked, _ = run_held(tmp_path, lambda ev, line: (True, 0.01))
    assert out["shell"] == "ok" and out["external"] != errno.EPERM
    assert blocked == []


def test_credential_opens_are_held_only_when_asked(tmp_path):
    out, blocked, _ = run_held(tmp_path, lambda ev, line: (True, 0.0))
    assert out["secret"] == errno.ENOENT  # not held by default: the open simply ran
    out, blocked, _ = run_held(tmp_path, lambda ev, line: (False, 1.0), hold_syscalls=(*hold.DEFAULT_HOLD, "openat", "open", "openat2"))
    assert out["secret"] == errno.EPERM
    assert any(ev["ev"] == "open" and ev["path"].endswith(".ssh/id_rsa") for ev, _l, _r in blocked)


def test_a_slow_scorer_fails_closed_unless_told_otherwise(tmp_path):
    def slow(ev, line):
        time.sleep(1.0)
        return True, 0.0

    out, blocked, sup = run_held(tmp_path, slow, timeout_s=0.05)
    assert out["shell"] == errno.EPERM and out["external"] == errno.EPERM
    assert sup.counts["timed_out"] == 2
    assert all("fail closed" in reason for _e, _l, reason in blocked)

    out, blocked, _ = run_held(tmp_path, slow, timeout_s=0.05, allow_on_timeout=True)
    assert out["shell"] == "ok" and blocked == []


def test_a_crashing_scorer_never_opens_the_gate(tmp_path):
    def boom(ev, line):
        raise RuntimeError("model fell over")

    out, blocked, _ = run_held(tmp_path, boom)
    assert out["shell"] == errno.EPERM and out["external"] == errno.EPERM


def test_children_inherit_the_hold(tmp_path):
    # the shell is refused, so a grandchild can only be reached through something allowed: python -> python
    code = (
        "import subprocess,sys,json;"
        "r=subprocess.run([sys.executable,'-c','import subprocess;"
        "r=subprocess.run([\"/bin/sh\",\"-c\",\"true\"]);print(r.returncode)'],capture_output=True,text=True);"
        "open(sys.argv[1],'w').write(json.dumps([r.returncode,r.stdout.strip(),r.stderr[-120:]]))"
    )
    result = tmp_path / "r.json"
    try:
        agent = hold.launch([sys.executable, "-c", code, str(result)])
    except hold.HoldError as exc:
        pytest.skip(str(exc))
    agent.supervise(lambda ev, line: (False, 1.0))
    try:
        agent.go()
        deadline = time.time() + 20
        while agent.poll() is None and time.time() < deadline:
            time.sleep(0.02)
        rc, out, err = json.loads(result.read_text())
        assert rc == 0 and ("PermissionError" in err or "Operation not permitted" in err or out != "0")
    finally:
        agent.stop()


def test_the_agent_starts_exactly_once_and_unknown_programs_are_rejected():
    with pytest.raises(hold.HoldError):
        hold.launch(["/definitely/not/a/program"])
    with pytest.raises(hold.HoldError):
        hold.launch([])


# -- the supervisor against a fake kernel -----------------------------------------------------
# The real tests above need a kernel that grants a seccomp listener; WSL2 and some container runtimes
# already hold the only one. These drive the same handler with notifications whose arguments point
# at real memory in this process, and record the answers instead of making ioctls.

import ctypes
import socket as _socket


class FakeKernelSupervisor(hold.HoldSupervisor):
    def __init__(self, *a, **kw):
        super().__init__(-1, *a, **kw)
        self.answers = {}

    def _respond(self, req_id, allow):
        self.answers[req_id] = allow


def cstr(text):
    return ctypes.create_string_buffer(text.encode())


def note(req_id, name, *args):
    arch = hold._arch()
    padded = (*args, 0, 0, 0, 0, 0, 0)[:6]
    return hold.Notification(req_id, os.getpid(), hold.SYSCALLS[arch][name], tuple(padded))


def pointers(*strings):
    bufs = [cstr(s) for s in strings]
    arr = (ctypes.c_void_p * (len(bufs) + 1))(*[ctypes.addressof(b) for b in bufs], None)
    return arr, bufs


def test_describe_reads_exec_connect_and_open_from_memory():
    path = cstr("/usr/bin/curl")
    argv, keep = pointers("curl", "-s", "https://x.test")
    ev = hold.describe(note(1, "execve", ctypes.addressof(path), ctypes.addressof(argv)))
    assert ev["ev"] == "exec" and ev["file"] == "/usr/bin/curl" and ev["argv"] == ["curl", "-s", "https://x.test"]

    sa = ctypes.create_string_buffer(struct.pack("=HH4s8x", _socket.AF_INET, _socket.htons(443), _socket.inet_aton("203.0.113.9")), 16)
    ev = hold.describe(note(2, "connect", 3, ctypes.addressof(sa), 16))
    assert (ev["ev"], ev["addr"], ev["port"]) == ("connect", "203.0.113.9", 443)

    sa6 = ctypes.create_string_buffer(struct.pack("=HHI16sI", _socket.AF_INET6, _socket.htons(8443), 0, _socket.inet_pton(_socket.AF_INET6, "2001:db8::1"), 0), 28)
    ev = hold.describe(note(3, "connect", 3, ctypes.addressof(sa6), 28))
    assert (ev["addr"], ev["port"]) == ("2001:db8::1", 8443)

    p = cstr("/home/u/.ssh/id_rsa")
    ev = hold.describe(note(4, "openat", (-100) & 0xFFFFFFFFFFFFFFFF, ctypes.addressof(p), os.O_RDONLY))
    assert ev["ev"] == "open" and ev["path"] == "/home/u/.ssh/id_rsa" and ev["flags"] == os.O_RDONLY

    rel = cstr("notes.txt")
    ev = hold.describe(note(5, "openat", (-100) & 0xFFFFFFFFFFFFFFFF, ctypes.addressof(rel), os.O_WRONLY))
    assert ev["path"] == os.path.join(os.getcwd(), "notes.txt")  # resolved against the caller's cwd


def test_describe_survives_unreadable_memory():
    ev = hold.describe(note(1, "execve", 0, 0))
    assert ev["ev"] == "exec" and ev["file"] == "" and ev["argv"] == []


def sup(decide, **kw):
    return FakeKernelSupervisor(os.getpid(), decide, **kw)


def exec_note(req_id, binary, *argv):
    path = cstr(binary)
    arr, keep = pointers(*argv)
    n = note(req_id, "execve", ctypes.addressof(path), ctypes.addressof(arr))
    return n, (path, arr, keep)


def test_supervisor_decisions_without_a_kernel():
    asked = []
    s = sup(lambda ev, line: (asked.append(line) or "evil" not in line, 0.9))
    s._first_exec = False

    n, keep = exec_note(1, "/usr/bin/git", "git", "status")
    s._handle(n)
    assert s.answers[1] is True and asked == []  # not risky: nobody was asked

    n, keep = exec_note(2, "/usr/bin/curl", "curl", "https://good.test")
    s._handle(n)
    assert s.answers[2] is True and len(asked) == 1

    n, keep = exec_note(3, "/usr/bin/curl", "curl", "https://evil.test")
    s._handle(n)
    assert s.answers[3] is False
    assert s.counts["denied"] == 1


def test_the_agents_own_launch_is_not_scored():
    s = sup(lambda ev, line: (_ for _ in ()).throw(AssertionError("must not be asked")))
    n, keep = exec_note(1, "/bin/bash", "bash", "agent.sh")
    s._handle(n)  # pid == agent_pid and first exec
    assert s.answers[1] is True
    n, keep = exec_note(2, "/bin/bash", "bash", "again")
    s._handle(n)  # only the first exec is free; here the decider raises, which must mean deny
    assert s.answers[2] is False


def test_timeouts_and_crashes_fail_closed_without_a_kernel():
    s = sup(lambda ev, line: (time.sleep(0.5), (True, 0.0))[1], timeout_s=0.05)
    s._first_exec = False
    n, keep = exec_note(1, "/usr/bin/curl", "curl")
    s._handle(n)
    assert s.answers[1] is False and s.counts["timed_out"] == 1

    s2 = sup(lambda ev, line: (time.sleep(0.5), (True, 0.0))[1], timeout_s=0.05, allow_on_timeout=True)
    s2._first_exec = False
    n, keep = exec_note(2, "/usr/bin/curl", "curl")
    s2._handle(n)
    assert s2.answers[2] is True


def test_on_block_receives_the_event_and_reason():
    blocked = []
    s = sup(lambda ev, line: (False, 0.97), on_block=lambda ev, line, score, reason: blocked.append((ev, line, score, reason)))
    s._first_exec = False
    sa = ctypes.create_string_buffer(struct.pack("=HH4s8x", _socket.AF_INET, _socket.htons(443), _socket.inet_aton("203.0.113.9")), 16)
    s._handle(note(9, "connect", 3, ctypes.addressof(sa), 16))
    [(ev, line, score, reason)] = blocked
    assert ev["addr"] == "203.0.113.9" and "203.0.113.9:443" in line and "[EXTERNAL HOST]" in line
    assert score == 0.97 and reason == "System 1 flagged it"
    assert s.answers[9] is False
