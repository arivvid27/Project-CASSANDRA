"""Per-agent loss accounting and fair-share rate limiting (ebpf/cassandra_loss.h).

The unprivileged tests cover the collector's parsing and the CLI; the privileged ones load the real
objects (root needed, skipped otherwise) and check the properties that matter: a flood is limited,
what matters is never limited, and the loss is reported against the agent that caused it.
"""
import json

import pytest

import main
from telemetry.ebpf import EbpfCollector, EbpfError
from test_ebpf_hard import HARD_OBJ, HELPER, _collector, _run_helper, needs_root  # noqa: F401


# -- collector ---------------------------------------------------------------------------------


def _loss(c, root, full, limited):
    c._ingest(json.dumps({"type": "loss", "root": root, "ringfull": full, "limited": limited}))


def test_loss_listeners_get_only_the_new_losses():
    c = EbpfCollector(command=["true"])
    seen = []
    c.loss_listeners.append(lambda root, full, limited: seen.append((root, full, limited)))
    _loss(c, 7, 0, 5)
    _loss(c, 7, 0, 5)  # cumulative and unchanged: nothing new
    _loss(c, 7, 2, 9)
    _loss(c, 8, 1, 0)
    assert seen == [(7, 0, 5), (7, 2, 4), (8, 1, 0)]
    assert c.loss() == {7: (2, 9), 8: (1, 0)}


def test_a_broken_loss_listener_does_not_stop_the_reader():
    c = EbpfCollector(command=["true"])
    seen = []
    c.loss_listeners += [lambda *a: 1 / 0, lambda *a: seen.append(a)]
    _loss(c, 1, 1, 0)
    assert seen == [(1, 1, 0)]


@pytest.mark.parametrize("line", [{"type": "loss"}, {"type": "loss", "root": "x"}, {"type": "loss", "root": 1, "ringfull": "a"}])
def test_malformed_loss_lines_are_ignored(line):
    c = EbpfCollector(command=["true"])
    c.loss_listeners.append(lambda *a: pytest.fail("no listener call expected"))
    c._ingest(json.dumps(line))
    assert c.loss() == {}


def test_rate_command_and_validation():
    c = _collector()
    c.set_rate(500)
    c.set_rate(0)
    assert "".join(c._proc.stdin.sent).splitlines() == ["rate 500", "rate 0"]
    for bad in (-1, 10**9, "5", True, 1.5):
        with pytest.raises(EbpfError):
            c.set_rate(bad)


def test_parser_flags():
    ns = main.parse_args(["--pid", "1", "--telemetry", "x", "--intent", "i", "--ebpf", "--ebpf-rate", "300", "--ebpf-on-loss", "warn"])
    assert ns.ebpf_rate == 300 and ns.ebpf_on_loss == "warn"
    ns = main.parse_args(["--pid", "1", "--telemetry", "x", "--intent", "i", "--ebpf"])
    assert ns.ebpf_rate is None and ns.ebpf_on_loss == "trip" and ns.ebpf_loss_threshold == 1
    ns = main.parse_args(["--pid", "1", "--telemetry", "x", "--intent", "i", "--ebpf", "--ebpf-loss-threshold", "500"])
    assert ns.ebpf_loss_threshold == 500
    with pytest.raises(SystemExit):
        main.parse_args(["--pid", "1", "--telemetry", "x", "--intent", "i", "--ebpf", "--ebpf-loss-threshold", "0"])
    with pytest.raises(SystemExit):
        main.parse_args(["--pid", "1", "--telemetry", "x", "--intent", "i", "--ebpf", "--ebpf-rate", "-5"])


# -- the real kernel ---------------------------------------------------------------------------

FLOOD = """
for i in range(4000):
    try:
        open(f"{FLOOD_DIR}/f{i}").close()
    except OSError:
        pass
"""


def _flood_files(tmp_path, n=4000):
    """n distinct files: re-opening one file is coalesced in the kernel, so a flood must use many."""
    d = tmp_path / "flood"
    d.mkdir()
    for i in range(n):
        (d / f"f{i}").write_text("x")
    return d


def _flood_script(d):
    return f"FLOOD_DIR = {str(d)!r}\n" + FLOOD


def _opens(parsed, path):
    """Opens of `path`: a file, or any file inside a directory."""
    return [e for e in parsed if e.get("ev") == "open" and (e.get("path") == str(path) or str(e.get("path", "")).startswith(str(path) + "/"))]


def _losses(parsed):
    return [e for e in parsed if e.get("type") == "loss"]


@needs_root
def test_a_flood_of_reads_is_limited_and_charged_to_the_agent(tmp_path):
    target = _flood_files(tmp_path)
    parsed, _o, _r = _run_helper(_flood_script(target), "rate 200", "add {pid}")
    seen = len(_opens(parsed, target))
    # 4000 reads against a bucket of 200 (the interpreter's own start-up reads draw on it too): a few
    # hundred get through at most, the rest are counted against this agent and nothing else is lost
    assert seen < 600, seen
    limited = max((e["limited"] for e in _losses(parsed)), default=0)
    assert limited > 3000 and seen + limited >= 4000, (seen, limited)
    assert all(e["ringfull"] == 0 for e in _losses(parsed))


@needs_root
def test_without_a_limit_every_read_is_reported(tmp_path):
    target = _flood_files(tmp_path)
    parsed, _o, _r = _run_helper(_flood_script(target), "rate 0", "add {pid}", wait=6.0)
    assert len(_opens(parsed, target)) == 4000
    assert not _losses(parsed)


@needs_root
def test_what_matters_is_never_limited(tmp_path):
    """Rate 1: reads are all but gone, but an exec, a write and a connect still arrive."""
    target = _flood_files(tmp_path)
    out = tmp_path / "written.txt"
    script = _flood_script(target) + f"""
import socket, subprocess
open({str(out)!r}, "w").write("y")
subprocess.run(["/bin/true"])
s = socket.socket(); s.settimeout(0.2)
try:
    s.connect(("127.0.0.1", 9))
except OSError:
    pass
"""
    parsed, _o, _r = _run_helper(script, "rate 1", "add {pid}", wait=6.0)
    assert len(_opens(parsed, target)) < 50
    assert any(e.get("ev") == "open" and e.get("path") == str(out) for e in parsed)
    assert any(e.get("ev") == "exec" and "/true" in str(e.get("file")) for e in parsed)
    assert any(e.get("ev") == "connect" and e.get("port") == 9 for e in parsed)


@needs_root
def test_a_noisy_agent_does_not_limit_another(tmp_path):
    """The bucket is per agent: while one agent is being limited, a quiet one loses nothing."""
    import subprocess, sys, threading, time  # noqa: E401

    target = _flood_files(tmp_path)
    helper = subprocess.Popen([str(HELPER)], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1)
    lines = []
    threading.Thread(target=lambda: [lines.append(l) for l in helper.stdout], daemon=True).start()
    try:
        for _ in range(100):
            if any('"type":"ready"' in l for l in lines):
                break
            time.sleep(0.1)
        noisy = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(1)\n" + _flood_script(target)])
        quiet_script = "import time;time.sleep(1)\n" + f"for i in range(20): open({str(target)!r} + f'/f{{i}}').close()\n"
        quiet = subprocess.Popen([sys.executable, "-c", quiet_script])
        helper.stdin.write(f"rate 200\nadd {noisy.pid}\nadd {quiet.pid}\n")
        helper.stdin.flush()
        noisy.wait(timeout=20)
        quiet.wait(timeout=20)
        time.sleep(1.5)
        quiet_pid = quiet.pid
    finally:
        helper.stdin.close()
        helper.wait(timeout=10)
    parsed = [json.loads(l) for l in lines if l.startswith("{")]
    mine = [e for e in _opens(parsed, target) if e.get("root") == quiet_pid]
    assert len(mine) == 20
    assert quiet_pid not in {e["root"] for e in _losses(parsed)}
