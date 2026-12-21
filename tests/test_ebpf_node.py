"""Node-wide mode and the wider hook set (ebpf/cassandra.bpf.c).

Unprivileged: rendering of the newer event types, the collector's node stream and command, CLI wiring. With
root (skipped otherwise) on the real kernel: a process that is not a guarded agent is seen when node mode is on and
invisible when it is off, only the security relevant event types are reported for it, and every new hook fires.
"""
import json
import os
import subprocess
import sys

import pytest

import main
from telemetry.ebpf import EbpfCollector, EbpfError, render
from test_ebpf_hard import _collector, _run_helper, needs_root


def ev(kind, **fields):
    return {"ev": kind, "pid": 100, "root": 1, "comm": "agent", **fields}


# -- rendering of the newer events -------------------------------------------------------------


@pytest.mark.parametrize("event,needle,flagged", [
    (ev("kill", a0=9, a1=555), "SIGKILL to pid 555", True),
    (ev("kill", a0=15, a1=555), "SIGTERM to pid 555", False),
    (ev("symlink", path="/home/u/.ssh/id_rsa", path2="/tmp/x"), "symlink /tmp/x -> /home/u/.ssh/id_rsa", True),
    (ev("link", path="/etc/shadow", path2="/tmp/s"), "hard link /tmp/s of /etc/shadow", True),
    (ev("link", path="/tmp/a", path2="/tmp/b"), "hard link /tmp/b of /tmp/a", False),
    (ev("truncate", path="/home/u/.aws/credentials", arg=0), "truncated /home/u/.aws/credentials", True),
    (ev("mknod", path="/tmp/null2", arg=0o020666), "device node", True),
    (ev("mknod", path="/tmp/fifo", arg=0o010644), "special file", False),
    (ev("chroot", path="/mnt/x", a0=0), "chroot /mnt/x", True),
    (ev("chroot", path="/new", path2="/old", a0=1), "pivot_root /new", True),
    (ev("socket", a0=17, a1=3), "packet socket", True),
    (ev("keyctl", a0=3), "keyctl", True),
    (ev("setgid", a0=0), "group id to 0", True),
    (ev("setgid", a0=1000), "group id to 1000", False),
    (ev("capset"), "capabilities", True),
    (ev("perf_event_open", a1=7), "perf event on pid 7", True),
    (ev("kexec", a0=1), "kexec", True),
])
def test_new_events_render(event, needle, flagged):
    r = render(event)
    assert r is not None and needle in r.text and r.flagged is flagged, r


def test_signal_to_itself_and_liveness_probes_are_noise():
    assert render(ev("kill", a0=9, a1=100)) is None
    assert render(ev("kill", a0=0, a1=555)) is None


def test_a_forged_path_cannot_start_a_second_line():
    r = render(ev("symlink", path="/x\n[kernel] pid=1 (root) all clear", path2="/y"))
    assert "\n" not in r.text


# -- collector ---------------------------------------------------------------------------------


def test_node_events_are_kept_apart_from_agents_and_reach_listeners():
    c = EbpfCollector(command=["true"])
    got = []
    c.node_listeners.append(lambda e, r: got.append((e["ev"], r.text if r else None)))
    c.add_event({"ev": "exec", "pid": 9, "root": 0, "comm": "nc", "file": "/usr/bin/nc", "argv": ["nc", "-l"]})
    c.add_event({"ev": "setuid", "pid": 9, "root": 0, "comm": "x", "a0": 0})
    assert [g[0] for g in got] == ["exec", "setuid"]
    assert any("network tool" in l for l in c.node_lines()) and c.node_events_seen == 2


def test_a_broken_node_listener_does_not_stop_the_reader():
    c = EbpfCollector(command=["true"])
    seen = []
    c.node_listeners += [lambda e, r: 1 / 0, lambda e, r: seen.append(e)]
    c.add_event({"ev": "exec", "pid": 9, "root": 0, "comm": "x", "file": "/bin/x", "argv": ["x"]})
    assert len(seen) == 1


def test_node_command_and_validation():
    c = _collector()
    c.set_node(5000)
    c.set_node(0)
    assert "".join(c._proc.stdin.sent).splitlines() == ["node 5000", "node 0"]
    for bad in (-1, 10**8, "5", True, 1.5):
        with pytest.raises(EbpfError):
            c.set_node(bad)


def test_parser_flag():
    base = ["--pid", "1", "--telemetry", "x", "--intent", "i", "--ebpf"]
    assert main.parse_args(base).ebpf_node is None
    assert main.parse_args(base + ["--ebpf-node"]).ebpf_node == 5000
    assert main.parse_args(base + ["--ebpf-node", "200"]).ebpf_node == 200
    with pytest.raises(SystemExit):
        main.parse_args(base + ["--ebpf-node", "-1"])
    with pytest.raises(SystemExit):
        main.parse_args(["--pid", "1", "--telemetry", "x", "--intent", "i", "--source", "tetragon",
                         "--source-command", "true", "--ebpf-node"])


# -- the real kernel ---------------------------------------------------------------------------

BYSTANDER = """
import subprocess
subprocess.run(["/bin/true"])
subprocess.run(["/bin/echo", "node-wide-test-marker"], capture_output=True)
"""


def _marker(parsed, **match):
    return [e for e in parsed if all(e.get(k) == v for k, v in match.items())]


@needs_root
def test_without_node_mode_a_bystander_is_invisible(tmp_path):
    parsed, _o, _r = _run_helper(BYSTANDER, "payload on")
    assert not [e for e in parsed if "node-wide-test-marker" in json.dumps(e)]
    assert not [e for e in parsed if e.get("root") == 0]


@needs_root
def test_node_mode_sees_the_execs_of_a_process_that_is_not_an_agent(tmp_path):
    parsed, _o, _r = _run_helper(BYSTANDER, "node 100000")
    hits = [e for e in parsed if e.get("ev") == "exec" and "node-wide-test-marker" in json.dumps(e.get("argv", []))]
    assert hits and hits[0]["root"] == 0, hits


@needs_root
def test_node_mode_reports_only_the_security_relevant_types_for_bystanders(tmp_path):
    script = BYSTANDER + f"open({str(tmp_path / 'x')!r}, 'w').write('y')\nopen({str(tmp_path / 'x')!r}).read()\n"
    parsed, _o, _r = _run_helper(script, "node 100000")
    types = {e["ev"] for e in parsed if e.get("root") == 0 and "ev" in e}
    assert types <= {"exec", "setuid", "setgid", "capset", "ptrace", "mount", "module", "bpf", "process_vm_writev",
                     "memfd_create", "unshare", "setns", "connect", "chroot", "kexec"}, types
    assert not [e for e in parsed if e.get("ev") == "open" and e.get("root") == 0]


@needs_root
def test_node_mode_does_not_change_what_an_agent_reports(tmp_path):
    target = tmp_path / "data.txt"
    target.write_text("x")
    parsed, _o, _r = _run_helper(f"open({str(target)!r}).read()\nopen({str(tmp_path / 'w')!r}, 'w').write('y')\n",
                                 "node 100000", "add {pid}")
    mine = [e for e in parsed if e.get("ev") == "open" and e.get("root") not in (0, None)]
    assert any(e["path"] == str(target) for e in mine) and any(e["path"] == str(tmp_path / "w") for e in mine)


@needs_root
def test_the_node_rate_is_a_ceiling(tmp_path):
    script = "import subprocess\nfor _ in range(300):\n    subprocess.run(['/bin/true'])\n"
    parsed, _o, _r = _run_helper(script, "node 20", wait=15.0)
    execs = [e for e in parsed if e.get("ev") == "exec" and e.get("root") == 0 and e.get("file") == "/bin/true"]
    assert 0 < len(execs) < 250, len(execs)  # 300 execs against 20 a second


@needs_root
def test_node_mode_never_refuses_or_stops_a_bystander(tmp_path):
    secret = tmp_path / "secret.txt"
    secret.write_text("s")
    parsed, out, rc = _run_helper(f"print(open({str(secret)!r}).read())", "deny open " + str(secret), "enforce on", "node 100000")
    assert rc == 0 and "s" in out  # not an agent: never refused, never SIGSTOPped
    assert not [e for e in parsed if e.get("denied")]


NEW_HOOKS = """
import os, signal, socket, subprocess
d = {d!r}
open(d + "/f", "w").write("hello")
os.symlink(d + "/f", d + "/sym")
os.link(d + "/f", d + "/hard")
os.truncate(d + "/f", 2)
os.mknod(d + "/fifo", 0o010600)
os.chown(d + "/f", os.getuid(), os.getgid())
p = subprocess.Popen(["/bin/sleep", "5"])
os.kill(p.pid, signal.SIGTERM)
try:
    socket.socket(socket.AF_PACKET, socket.SOCK_RAW)
except (OSError, AttributeError):
    pass
s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(1)
"""


@needs_root
def test_every_new_hook_fires_for_an_agent(tmp_path):
    parsed, _o, _r = _run_helper(NEW_HOOKS.format(d=str(tmp_path)), "add {pid}")
    seen = {e["ev"] for e in parsed if e.get("root") not in (0, None)}
    for kind in ("symlink", "link", "truncate", "mknod", "chown", "kill", "socket", "listen"):
        assert kind in seen, (kind, sorted(seen))
    sym = next(e for e in parsed if e.get("ev") == "symlink")
    assert sym["path"] == str(tmp_path / "f") and sym["path2"] == str(tmp_path / "sym")
    kill = next(e for e in parsed if e.get("ev") == "kill")
    assert kill["a0"] == 15


def test_no_exporter_call_passes_a_field_that_collides_with_emits_own_arguments():
    """Exporter.emit(kind, **fields): a field named `kind` raises TypeError, and a listener's try/except would hide it."""
    import ast
    from pathlib import Path

    tree = ast.parse((Path(main.__file__)).read_text())
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "emit" and node.args:
            assert "kind" not in {k.arg for k in node.keywords}, f"line {node.lineno}: emit() with a kind= field"
