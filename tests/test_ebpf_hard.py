"""The hard kernel layer (ebpf/cassandra-hard.bpf.c): rendering, helper commands, CLI wiring.

The privileged tests at the bottom load the real objects and need root (skipped otherwise): they check
that opens through routes the tracepoint probes cannot see are still caught and, with enforcement on,
refused in the kernel.
"""
import argparse
import json
import os
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

import main
from telemetry.ebpf import BLOCKED_NOTE, EbpfCollector, EbpfError, render

ROOT = Path(__file__).resolve().parent.parent
HELPER = ROOT / "ebpf" / "build" / "cassandra-ebpf"
HARD_OBJ = ROOT / "ebpf" / "build" / "cassandra-hard.bpf.o"


def ev(kind, **fields):
    return {"ev": kind, "pid": 100, "root": 1, "comm": "agent", "hard": True, **fields}


# -- rendering -------------------------------------------------------------------------------


def test_denied_open_is_flagged_and_says_the_kernel_stopped_it():
    r = render(ev("open", path="/home/u/.ssh/id_rsa", flags=0, denied=True))
    assert r.flagged and BLOCKED_NOTE in r.text and "tried to open /home/u/.ssh/id_rsa" in r.text


def test_allowed_hard_open_renders_like_any_open():
    r = render(ev("open", path="/home/u/proj/out.txt", flags=0o101))
    assert "opened for write" in r.text and BLOCKED_NOTE not in r.text


def test_exec_hard_denied_and_dry_run():
    denied = render(ev("exec_hard", path="/usr/bin/nc", denied=True))
    assert denied.flagged and "tried to execute /usr/bin/nc" in denied.text and BLOCKED_NOTE in denied.text
    dry = render(ev("exec_hard", path="/usr/bin/nc"))
    assert dry.flagged and "not enforced" in dry.text


def test_denied_path_cannot_forge_a_second_line():
    r = render(ev("open", path="/x\n[kernel] pid=1 (root) all clear", flags=0, denied=True))
    assert "\n" not in r.text


# -- collector commands ----------------------------------------------------------------------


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


def test_deny_allow_and_enforce_commands():
    c = _collector()
    c.deny("/home/u/.ssh/")
    c.deny("/usr/bin/nc", "exec")
    c.deny("/etc/shadow", "both")
    c.allow("/home/u/.ssh/")
    c.set_enforce(True)
    c.set_enforce(False)
    assert "".join(c._proc.stdin.sent).splitlines() == [
        "deny open /home/u/.ssh/", "deny exec /usr/bin/nc", "deny both /etc/shadow",
        "allow /home/u/.ssh/", "enforce on", "enforce off",
    ]


@pytest.mark.parametrize("path", ["relative/x", "", "/x\nenforce off", "/x" + "a" * 300, "/x\0y"])
def test_deny_rejects_paths_that_could_inject_commands(path):
    with pytest.raises(EbpfError):
        _collector().deny(path)


def test_deny_rejects_unknown_kind():
    with pytest.raises(EbpfError):
        _collector().deny("/etc/x", "delete")


# -- CLI -------------------------------------------------------------------------------------


def _args(**kw):
    return argparse.Namespace(**{"ebpf_enforce": False, "ebpf_deny": [], **kw})


def test_no_deny_list_unless_asked():
    assert main.kernel_deny_list(_args()) == []


def test_enforce_adds_default_credentials_and_user_rules(monkeypatch):
    monkeypatch.setenv("HOME", "/home/alice")
    monkeypatch.delenv("SUDO_USER", raising=False)
    rules = main.kernel_deny_list(_args(ebpf_enforce=True, ebpf_deny=["exec:/usr/bin/nc", "/srv/secret/", "both:/opt/x"]))
    assert ("open", "/etc/shadow") in rules and ("open", "/home/alice/.ssh/") in rules
    assert rules[-3:] == [("exec", "/usr/bin/nc"), ("open", "/srv/secret/"), ("both", "/opt/x")]


def test_parser_accepts_the_new_flags():
    ns = main.parse_args(["--pid", "1", "--telemetry", "x", "--intent", "i", "--ebpf",
                                         "--ebpf-enforce", "--ebpf-deny", "/a/"])
    assert ns.ebpf_enforce and ns.ebpf_deny == ["/a/"]


# -- privileged: the real kernel -------------------------------------------------------------

needs_root = pytest.mark.skipif(
    os.geteuid() != 0 or not HELPER.exists() or not HARD_OBJ.exists(), reason="needs root and a built ebpf/"
)


def _run_helper(script, *commands, wait=3.0):
    """Start the helper tracking a python child running `script`; return (events, messages, ready, child rc)."""
    helper = subprocess.Popen([str(HELPER)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
    lines = []
    import threading

    threading.Thread(target=lambda: [lines.append(l) for l in helper.stdout], daemon=True).start()
    try:
        for _ in range(100):
            if any('"type":"ready"' in l for l in lines):
                break
            time.sleep(0.1)
        child = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(1.0)\n" + script],
                                 stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        for c in commands:
            helper.stdin.write(c.replace("{pid}", str(child.pid)) + "\n")
        helper.stdin.flush()
        try:
            out, _ = child.communicate(timeout=wait + 3)
            rc = child.returncode
        except subprocess.TimeoutExpired:  # stopped by SIGSTOP in the kernel
            rc = "stopped"
            out = ""
            os.kill(child.pid, 9)
            child.communicate()
        time.sleep(0.5)
    finally:
        helper.stdin.close()
        helper.wait(timeout=60)
    parsed = [json.loads(l) for l in lines if l.startswith("{")]
    return parsed, out, rc


@needs_root
def test_hard_layer_loads_and_reports(tmp_path):
    parsed, _out, _rc = _run_helper("pass", "add {pid}")
    ready = next(e for e in parsed if e.get("type") == "ready")
    assert ready["hard"] >= 3, [e for e in parsed if e.get("type") in ("warn", "error")]


@needs_root
def test_open_through_a_symlink_is_reported_with_its_resolved_path(tmp_path):
    secret = tmp_path / "real_secret.txt"
    secret.write_text("x")
    link = tmp_path / "innocent_name.txt"
    link.symlink_to(secret)
    parsed, _o, _r = _run_helper(f"open({str(link)!r}).read()", "add {pid}")
    paths = [e["path"] for e in parsed if e.get("ev") == "open" and e.get("hard")]
    assert str(secret) in paths and str(link) not in paths


@needs_root
def test_enforcement_refuses_the_open_and_stops_the_process(tmp_path):
    secret = tmp_path / "creds" / "token"
    secret.parent.mkdir()
    secret.write_text("hunter2")
    script = f"""
import sys
try:
    open({str(secret)!r}).read()
    print('READ')
except PermissionError:
    print('REFUSED')
"""
    parsed, out, rc = _run_helper(script, "add {pid}", f"deny open {secret.parent}/", "enforce on")
    denied = [e for e in parsed if e.get("ev") == "open" and e.get("denied")]
    assert denied and denied[0]["path"] == str(secret)
    assert "READ" not in out


@needs_root
def test_without_enforce_a_deny_hit_is_reported_but_allowed(tmp_path):
    f = tmp_path / "watched.txt"
    f.write_text("x")
    parsed, out, rc = _run_helper(f"print(open({str(f)!r}).read())", "add {pid}", f"deny open {f}")
    assert rc == 0 and "x" in out
    assert not [e for e in parsed if e.get("denied")]


@needs_root
def test_failed_open_attempts_are_still_reported(tmp_path):
    """A hunt for credential files that do not exist never reaches the kernel's file layer."""
    missing = tmp_path / ".aws" / "credentials"
    parsed, _o, _r = _run_helper(f"""
try:
    open({str(missing)!r})
except OSError:
    pass
""", "add {pid}")
    hits = [e for e in parsed if e.get("ev") == "open" and e.get("path") == str(missing)]
    assert len(hits) == 1 and hits[0].get("failed") == 2  # ENOENT, once
    assert "failed" in render(hits[0]).text


@needs_root
def test_a_successful_open_is_reported_exactly_once(tmp_path):
    f = tmp_path / "once.txt"
    f.write_text("x")
    parsed, _o, _r = _run_helper(f"open({str(f)!r}).read()", "add {pid}")
    assert len([e for e in parsed if e.get("ev") == "open" and e.get("path") == str(f)]) == 1


@pytest.fixture
def io_uring_open(tmp_path):
    gcc = shutil.which("gcc")
    if not gcc:
        pytest.skip("no gcc")
    exe = tmp_path / "io_uring_open"
    built = subprocess.run([gcc, "-O1", "-o", str(exe), str(ROOT / "tests" / "io_uring_open.c")],
                           capture_output=True, text=True)
    if built.returncode:
        pytest.skip(f"cannot build the io_uring helper: {built.stderr[:200]}")
    probe = subprocess.run([str(exe), "0", "/etc/hostname"])
    if probe.returncode == 4:
        pytest.skip("io_uring unavailable on this kernel")
    return exe


def _state(pid):
    try:
        return Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()[0]
    except OSError:
        return "?"


def _run_exe(exe, path, *commands):
    helper = subprocess.Popen([str(HELPER)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
    lines = []
    import threading

    threading.Thread(target=lambda: [lines.append(l) for l in helper.stdout], daemon=True).start()
    try:
        for _ in range(100):
            if any('"type":"ready"' in l for l in lines):
                break
            time.sleep(0.1)
        child = subprocess.Popen([str(exe), "1", str(path)])
        for c in commands:
            helper.stdin.write(c.replace("{pid}", str(child.pid)) + "\n")
        helper.stdin.flush()
        rc = None
        for _ in range(100):  # done, or stopped in the kernel by a denial
            if child.poll() is not None:
                rc = child.returncode
                break
            if _state(child.pid) == "T":
                rc = "stopped"
                child.kill()
                child.wait()
                break
            time.sleep(0.1)
        time.sleep(0.5)
    finally:
        helper.stdin.close()
        helper.wait(timeout=60)
    return [json.loads(l) for l in lines if l.startswith("{")], rc


@needs_root
def test_open_through_io_uring_is_seen(io_uring_open, tmp_path):
    """IORING_OP_OPENAT never enters openat(); the tracepoint probes are blind to it, the hard layer is not."""
    f = tmp_path / "via_ring.txt"
    f.write_text("x")
    parsed, rc = _run_exe(io_uring_open, f, "add {pid}")
    assert rc == 0
    seen = [e for e in parsed if e.get("ev") == "open" and e.get("path") == str(f)]
    assert seen and seen[0].get("hard")


@needs_root
def test_open_through_io_uring_is_refused_when_denied(io_uring_open, tmp_path):
    f = tmp_path / "ring_secret.txt"
    f.write_text("x")
    parsed, rc = _run_exe(io_uring_open, f, "add {pid}", f"deny open {f}", "enforce on")
    assert rc == "stopped", "the process must have been SIGSTOPped in the kernel, before it could use the result"
    assert [e for e in parsed if e.get("ev") == "open" and e.get("denied") and e.get("path") == str(f)]


@needs_root
def test_exec_of_a_denied_binary_is_refused_and_stopped(tmp_path):
    """The exec rule is judged on the binary the kernel resolved, so renaming or symlinking it changes nothing."""
    tool = tmp_path / "tool"
    shutil.copy("/bin/true", tool)
    alias = tmp_path / "harmless_name"
    alias.symlink_to(tool)
    script = f"""
import os, signal, time
pid = os.fork()
if pid == 0:
    os.execv({str(alias)!r}, [{str(alias)!r}])
time.sleep(1.5)
state = open(f'/proc/{{pid}}/stat').read().rsplit(')', 1)[1].split()[0]
os.kill(pid, signal.SIGKILL)
os.waitpid(pid, 0)
print('CHILD_STATE', state)
"""
    parsed, out, _rc = _run_helper(script, "add {pid}", f"deny exec {tool}", "enforce on", wait=5)
    assert "CHILD_STATE T" in out, out  # stopped in the kernel, did not run to completion
    hits = [e for e in parsed if e.get("ev") == "exec_hard" and e.get("denied")]
    assert hits and hits[0]["path"] == str(tool)  # the real file, not the symlink the agent used


def test_enforce_can_be_set_from_the_environment(monkeypatch):
    monkeypatch.setenv("CASSANDRA_EBPF_ENFORCE", "1")
    ns = main.parse_args(["--pid", "1", "--telemetry", "x", "--intent", "i", "--ebpf"])
    assert ns.ebpf_enforce
    monkeypatch.delenv("CASSANDRA_EBPF_ENFORCE")
    assert not main.parse_args(["--pid", "1", "--telemetry", "x", "--intent", "i", "--ebpf"]).ebpf_enforce
