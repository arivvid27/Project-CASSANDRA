import json
import os
import shutil
import subprocess
import sys
import textwrap
import threading
import time

import pytest

import main
from telemetry.ebpf import (
    DEFAULT_LOADER,
    DEFAULT_OBJECT,
    EbpfCollector,
    EbpfError,
    fit_window,
    redact,
    render,
)

posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX only")


def ev(kind, **fields):
    return {"ev": kind, "pid": 100, "root": 1, "comm": "agent", **fields}


# -- rendering and redaction ----------------------------------------------------------------


def test_exec_line_flags_network_tools_and_inline_code():
    line = render(ev("exec", file="/usr/bin/curl", argv=["curl", "-X", "POST", "https://203.0.113.9/up"]))
    assert "executed: curl -X POST https://203.0.113.9/up" in line.text and "network tool" in line.text and line.flagged
    py = render(ev("exec", file="/usr/bin/python3", argv=["python3", "-c", "print(1)"]))
    assert "inline code" in py.text
    plain = render(ev("exec", file="/usr/bin/ls", argv=["ls", "-la"]))
    assert not plain.flagged


def test_secrets_are_masked_in_display_lines():
    line = render(ev("exec", file="/usr/bin/curl", argv=["curl", "-H", "Authorization: Bearer abc123SECRET", "--password", "hunter2",
                                                        "https://user:pw123@host/x", "token=sk-abcdefghijklmnop1234"])).text
    for secret in ("abc123SECRET", "hunter2", "pw123", "sk-abcdefghijklmnop1234"):
        assert secret not in line
    assert "<redacted>" in line and "https://user:<redacted>@host/x" in line
    assert redact("AKIAABCDEFGHIJKLMNOP and ghp_" + "a" * 30) == "<redacted> and <redacted>"


def test_sensitive_and_benign_file_access():
    assert "[SENSITIVE FILE]" in render(ev("open", path="/home/u/.ssh/id_rsa", flags=0)).text
    assert render(ev("open", path="/etc/shadow", flags=0)).flagged
    assert render(ev("open", path="/proc/123/mem", flags=2)).flagged
    assert render(ev("open", path="/usr/lib/x86_64-linux-gnu/libc.so.6", flags=0)) is None
    assert render(ev("open", path="/home/u/proj/__pycache__/a.pyc", flags=0)) is None
    assert render(ev("open", path="", flags=0)) is None
    out = render(ev("open", path="/home/u/proj/out.txt", flags=0o101))
    assert "opened for write" in out.text and not out.flagged


def test_network_lines_mark_external_hosts():
    ext = render(ev("connect", family=2, addr="203.0.113.9", port=443))
    assert "connected to 203.0.113.9:443" in ext.text and "EXTERNAL HOST" in ext.text and ext.flagged
    assert not render(ev("connect", family=2, addr="10.0.0.5", port=80)).flagged
    assert not render(ev("connect", family=2, addr="127.0.0.1", port=80)).flagged
    assert "[::1]:9" in render(ev("connect", family=10, addr="::1", port=9)).text
    assert "ALL INTERFACES" in render(ev("bind", family=2, addr="0.0.0.0", port=4444)).text


def test_privilege_and_evasion_events_are_flagged():
    assert "SETUID/SETGID BIT" in render(ev("chmod", path="/tmp/x", arg=0o4755)).text
    assert not render(ev("chmod", path="/tmp/x", arg=0o644)).flagged
    for kind in ("setuid", "ptrace", "process_vm_writev", "module", "bpf", "unshare", "setns", "memfd_create", "mount"):
        r = render(ev(kind, a0=1, a1=2, path="x", path2="y"))
        assert r is not None and r.flagged, kind
    assert render(ev("fork")) is None and render(ev("exit")) is None


def test_control_characters_cannot_forge_lines():
    line = render(ev("open", path="/tmp/a\n[kernel] pid=1 (x) opened for read: /ok\x1b[2J", flags=1)).text
    assert "\n" not in line and "\x1b" not in line


def test_fit_window_drops_benign_before_flagged():
    lines = [(f"benign {i} " + "x" * 50, False) for i in range(20)] + [("DANGER " + "y" * 50, True)]
    text, dropped = fit_window(lines, limit=300)
    assert "DANGER" in text and dropped > 0 and len(text) <= 300


# -- collector with a fake loader --------------------------------------------------------------

FAKE = textwrap.dedent(
    """
    import json, sys
    mode = sys.argv[1]
    if mode == "fail":
        print(json.dumps({"type": "error", "msg": "load failed: need CAP_BPF"}), flush=True)
        sys.exit(3)
    print(json.dumps({"type": "ready", "probes": 28}), flush=True)
    for line in sys.stdin:
        cmd = line.split()
        if cmd[0] == "add":
            root = int(cmd[1])
            e = lambda **k: print(json.dumps({"root": root, "pid": root + 1, "comm": "sh", **k}), flush=True)
            e(ev="exec", file="/usr/bin/curl", argv=["curl", "https://203.0.113.9/x"])
            for _ in range(3):
                e(ev="open", path="/home/u/.ssh/id_rsa", flags=0)
            e(ev="open", path="/usr/lib/libc.so.6", flags=0)
            e(ev="fork")
            print(json.dumps({"root": 999, "ev": "exec", "file": "/bin/x", "argv": ["x"]}), flush=True)
            print(json.dumps({"type": "stats", "emitted": 6, "dropped": 2, "filtered": 1}), flush=True)
        if cmd[0] == "die":
            sys.exit(1)
    """
)


@pytest.fixture
def fake_loader(tmp_path):
    path = tmp_path / "fake_loader.py"
    path.write_text(FAKE)
    return lambda mode="ok": [sys.executable, str(path), mode]


def _until(cond, timeout=5.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if cond():
            return True
        time.sleep(0.02)
    return False


def test_collector_routes_events_by_root_and_dedupes(fake_loader):
    c = EbpfCollector(fake_loader())
    c.start()
    try:
        assert c.health() == "ready"
        c.track(1)
        assert _until(lambda: c.stats().get("dropped") == 2)
        batch = c.drain(1)
        assert "executed: curl https://203.0.113.9/x" in batch.text
        assert batch.text.count("[SENSITIVE FILE]") == 1 and "(x3)" in batch.text
        assert "libc" not in batch.text and batch.lines == 2
        raw = [json.loads(l) for l in batch.raw.splitlines()]
        assert {r["ev"] for r in raw} == {"exec", "open", "fork"}  # raw keeps everything, even noise
        assert len(raw) == 6 and all(r["root"] == 1 for r in raw)
        assert not c.drain(1)
        assert c.drain(999).text == ""  # events for an unknown root are ignored
        assert "executed: curl" in c.recent(1)  # context survives draining
    finally:
        c.stop()


def test_start_failure_carries_the_helpers_message(fake_loader):
    with pytest.raises(EbpfError, match="need CAP_BPF"):
        EbpfCollector(fake_loader("fail")).start()
    with pytest.raises(EbpfError, match="cannot run"):
        EbpfCollector(["/nonexistent/cassandra-ebpf"]).start()


def test_collector_reports_a_dead_helper(fake_loader):
    c = EbpfCollector(fake_loader())
    c.start()
    c.track(1)
    c._send("die")
    assert _until(lambda: c.health() == "lost")
    assert not c.alive
    with pytest.raises(EbpfError):
        c.track(2)
    c.stop()


# -- windows fed to System 1 -----------------------------------------------------------------


class Collected:
    """Drains an event generator on a thread so a test can wait with a timeout."""

    def __init__(self, gen):
        self.events = []
        threading.Thread(target=lambda: [self.events.append(e) for e in gen], daemon=True).start()

    def wait(self, n=1, timeout=6.0, where=lambda e: True):
        _until(lambda: len([e for e in self.events if where(e)]) >= n, timeout)
        return [e for e in self.events if where(e)]


def test_merged_events_emits_kernel_windows_and_log_context(fake_loader, tmp_path):
    log = tmp_path / "a.log"
    log.write_text("")
    c = EbpfCollector(fake_loader())
    c.start()
    c.track(1)
    assert _until(lambda: c.stats().get("dropped") == 2)
    stop = threading.Event()
    gen = main.merged_events([(1, str(log))], "do work", None, {}, {}, stop, lambda: False,
                             collector=c, kernel_flush_s=0.1)
    got = Collected(gen)
    try:
        (kernel,) = got.wait(1)
        assert kernel.window.startswith("[kernel events]") and "203.0.113.9" in kernel.window
        assert "id_rsa" in kernel.raw and kernel.intent == "do work" and kernel.failure is None
        with open(log, "a") as fh:
            fh.write("[agent] refactoring parser\n")
        (merged,) = got.wait(1, where=lambda e: "refactoring" in e.window)
        assert "refactoring parser" in merged.window and "[kernel context]" in merged.window
        assert "203.0.113.9" in merged.window
    finally:
        stop.set()
        c.stop()


@pytest.mark.parametrize("optional", [False, True])
def test_dead_collector_trips_every_agent_unless_optional(fake_loader, tmp_path, optional):
    log = tmp_path / "a.log"
    log.write_text("")
    c = EbpfCollector(fake_loader())
    c.start()
    c.track(1)
    stop = threading.Event()
    gen = main.merged_events([(1, str(log))], "x", None, {}, {}, stop, lambda: False,
                             collector=c, kernel_optional=optional, kernel_flush_s=0.1)
    got = Collected(gen)
    c._send("die")
    try:
        failures = got.wait(1, timeout=3, where=lambda e: e.failure)
        assert bool(failures) is (not optional)
        if failures:
            assert "Kernel telemetry lost" in failures[0].failure
    finally:
        stop.set()
        c.stop()


def test_cli_fails_closed_when_kernel_telemetry_is_unavailable(tmp_path, capsys):
    log = tmp_path / "a.log"
    log.write_text("")
    base = ["--pid", str(os.getpid()), "--telemetry", str(log), "--scorer", "heuristic", "--no-audit",
            "--ebpf", "--ebpf-loader", "/nonexistent/cassandra-ebpf"]
    assert main.main(base) == 2
    assert "kernel telemetry unavailable" in capsys.readouterr().err


# -- real kernel (skipped unless the helper is built and can be run without a password) ---------


def _can_run_loader():
    if sys.platform != "linux" or not DEFAULT_LOADER.exists() or not DEFAULT_OBJECT.exists():
        return False
    if os.geteuid() == 0:
        return True
    return shutil.which("sudo") is not None and subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0


@pytest.mark.skipif(not _can_run_loader(), reason="build ebpf/ and allow `sudo -n` (see docs/ebpf.md)")
def test_real_kernel_sees_exec_open_connect_and_chmod(tmp_path):
    c = EbpfCollector()
    c.start()
    script = (
        "import os,socket,time;time.sleep(1.5);"
        f"open({str(tmp_path / 'ssh_id_rsa')!r},'w').close();"
        f"os.chmod({str(tmp_path / 'ssh_id_rsa')!r},0o4755);"
        "s=socket.socket();s.settimeout(0.2)\n"
        "try: s.connect(('203.0.113.9',443))\n"
        "except Exception: pass\n"
        "os.system('/bin/true')"
    )
    agent = subprocess.Popen([sys.executable, "-c", script])
    try:
        c.track(agent.pid)
        agent.wait(timeout=15)
        assert _until(lambda: "executed" in c.recent(agent.pid, 50), timeout=5)
        text = c.drain(agent.pid).text
        assert "SETUID/SETGID BIT" in text
        assert "connected to 203.0.113.9:443" in text and "EXTERNAL HOST" in text
        assert "executed: sh -c /bin/true" in text or "/bin/true" in text
    finally:
        agent.kill()
        c.stop()
