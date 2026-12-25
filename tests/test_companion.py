"""Companion mode: the helper guards, Tetragon's stream is read alongside it. Fakes only, no root."""
import json
import sys
import textwrap
import time

import pytest

import main as cli
from telemetry import sources
from telemetry.ebpf import EbpfError

HELPER = textwrap.dedent("""
    import json, sys, time
    print(json.dumps({"type": "ready", "pid": 1}), flush=True)
    for line in sys.stdin:
        if line.startswith("add "):
            root = int(line.split()[1])
            for ev in ({"ev": "exec", "pid": root + 1, "root": root, "comm": "sh", "file": "/bin/sh", "argv": ["sh"], "ts": 1},
                        {"ev": "connect", "pid": root + 1, "root": root, "comm": "sh", "family": 2, "addr": "1.2.3.4", "port": 80, "ts": 2}):
                print(json.dumps(ev), flush=True)
""")


def tetragon_line(kind, pid, ppid, **extra):
    proc = {"pid": pid, "binary": "/bin/x", "arguments": "", "uid": 0}
    body = {"process": proc, "parent": {"pid": ppid}, **extra}
    return json.dumps({kind: body})


def make(tmp_path, lines):
    stream = tmp_path / "tet.json"
    stream.write_text("")
    c = sources.CompanionCollector(
        [sys.executable, "-c", HELPER], tetragon_path=str(stream),
    )
    return c, stream


def wait(cond, timeout=6.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        time.sleep(0.05)
    return cond()


def test_both_streams_reach_the_same_agent(tmp_path):
    c, stream = make(tmp_path, [])
    seen = []
    c.start()
    try:
        c.listeners.append(lambda root, ev: seen.append(ev))
        c.track(500)
        assert wait(lambda: any(e["ev"] == "exec" for e in seen))  # the helper has now reported pid 501
        # Tetragon reports the agent's child (pid 501, learned from the helper) hooking a function of its own
        with open(stream, "a") as fh:
            fh.write(tetragon_line("process_kprobe", 501, 77, function_name="my_hook", policy_name="mine", action="KPROBE_ACTION_POST") + "\n")
            fh.write(tetragon_line("process_exec", 501, 500) + "\n")
            fh.write(tetragon_line("process_kprobe", 999, 1, function_name="other", policy_name="x") + "\n")  # not ours
        assert wait(lambda: any(e.get("via") == "tetragon" for e in seen))
        time.sleep(0.3)
        assert [e["rule"] for e in seen if e.get("via") == "tetragon"] == ["mine"]  # exec dropped, stranger unattributed
        assert any(e["ev"] == "connect" and "via" not in e for e in seen)  # the helper's own events are untouched
        assert all(e["root"] == 500 for e in seen)
    finally:
        c.stop()


def test_a_call_tetragon_killed_counts_as_refused(tmp_path):
    c, stream = make(tmp_path, [])
    seen = []
    c.start()
    try:
        c.listeners.append(lambda root, ev: seen.append(ev))
        c.track(700)
        with open(stream, "a") as fh:
            fh.write(tetragon_line("process_kprobe", 700, 1, function_name="security_file_open", policy_name="p", action="KPROBE_ACTION_SIGKILL") + "\n")
            fh.write(tetragon_line("process_kprobe", 700, 1, function_name="security_file_open", policy_name="p", action="KPROBE_ACTION_POST") + "\n")
        assert wait(lambda: len([e for e in seen if e.get("via")]) == 2)
        killed, observed = [e for e in seen if e.get("via")]
        assert killed["denied"] is True and not observed.get("denied")
    finally:
        c.stop()


def test_a_dead_tetragon_stream_fails_start_and_stops_the_helper(tmp_path):
    c = sources.CompanionCollector([sys.executable, "-c", HELPER], tetragon_command=["false"])
    with pytest.raises(EbpfError):
        c.start()
    assert not c.alive


def test_a_stream_that_ends_later_is_a_warning_not_a_failure(tmp_path):
    c, stream = make(tmp_path, [])
    c.start()
    try:
        c._ext._proc.terminate()
        assert wait(lambda: any("tetragon stream ended" in w for w in c.warnings()))
        assert c.alive  # the helper keeps guarding
    finally:
        c.stop()


def args(*extra):
    return cli.parse_args(["--pid", "1", "--telemetry", "x", "--ebpf", *extra])


def test_mode_choices_and_refusals():
    assert args().mode == "auto"
    assert args("--mode", "companion", "--source-file", "/tmp/t.json").mode == "companion"
    for bad in (["--mode", "companion", "--policy", "p.yaml"], ["--mode", "companion", "--ebpf-network"],
                ["--mode", "standalone", "--source-file", "/tmp/t.json"]):
        with pytest.raises(SystemExit):
            args(*bad)
    with pytest.raises(SystemExit):
        cli.parse_args(["--pid", "1", "--telemetry", "x", "--mode", "companion"])
    with pytest.raises(SystemExit):
        cli.parse_args(["--pid", "1", "--telemetry", "x", "--source", "tetragon", "--mode", "companion"])


def test_auto_picks_companion_only_when_tetragon_is_there(monkeypatch):
    a = args()
    monkeypatch.setattr(cli, "tetragon_running", lambda: False)
    assert cli.resolve_mode(a)[0] == "standalone"
    monkeypatch.setattr(cli, "tetragon_running", lambda: True)
    monkeypatch.setattr(cli.shutil, "which", lambda name: None)
    assert cli.resolve_mode(a)[0] == "standalone"  # nothing to read its stream with
    assert cli.resolve_mode(args("--source-file", "/tmp/t.json"))[0] == "companion"
    monkeypatch.setattr(cli.shutil, "which", lambda name: "/usr/bin/tetra")
    assert cli.resolve_mode(a)[0] == "companion"
    assert cli.resolve_mode(args("--policy", "p.yaml"))[0] == "standalone"  # our own policies were asked for
    assert cli.resolve_mode(args("--mode", "standalone"))[0] == "standalone"
    ext = cli.parse_args(["--pid", "1", "--telemetry", "x", "--source", "tetragon"])
    assert cli.resolve_mode(ext)[0] == "external"
