"""Every way CASSANDRA uses eBPF, exercised against the real kernel.

``test_every_probe_has_a_workload_step`` runs anywhere. The rest need the built helper and root
(or passwordless ``sudo -n``) and skip otherwise:

    sudo env PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider tests/test_ebpf_matrix.py -v
"""

import json
import os
import re
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

import main
from telemetry.ebpf import DEFAULT_LOADER, DEFAULT_OBJECT, EbpfCollector

ROOT = Path(__file__).resolve().parent.parent
WORKLOAD = ROOT / "tests" / "ebpf_workload.py"
sys.path.insert(0, str(WORKLOAD.parent))
import ebpf_workload  # noqa: E402

# Probe (syscall) -> the workload step that reaches it. A new SEC() in cassandra.bpf.c with no entry
# here fails the first test, so a probe can never be added without a way to trigger it.
PROBE_STEP = {
    "execve": "exec", "execveat": "execveat", "open": "open", "openat": "open", "openat2": "openat2",
    "unlink": "unlink", "unlinkat": "unlinkat", "chmod": "chmod", "fchmodat": "fchmodat",
    "rename": "rename", "renameat": "renameat", "renameat2": "renameat2", "connect": "connect",
    "bind": "bind", "sendto": "sendto", "setuid": "setuid", "setresuid": "setresuid", "ptrace": "ptrace",
    "bpf": "bpf", "init_module": "init_module", "finit_module": "finit_module",
    "process_vm_writev": "process_vm_writev", "unshare": "unshare", "setns": "setns",
    "memfd_create": "memfd_create", "mount": "mount",
    "write": "write", "sendmsg": "sendmsg", "sendmmsg": "sendmmsg",
    "io_uring_setup": "io_uring_setup", "io_uring_register": "io_uring_register", "io_uring_enter": "io_uring_enter",
    "kill": "kill", "tkill": "tkill", "tgkill": "tgkill", "symlink": "symlink", "symlinkat": "symlinkat",
    "link": "link", "linkat": "linkat", "truncate": "truncate", "mknod": "mknod", "mknodat": "mknodat",
    "chown": "chown", "fchownat": "fchownat", "chroot": "chroot", "pivot_root": "pivot_root", "socket": "socket",
    "listen": "listen", "accept": "accept", "accept4": "accept4", "keyctl": "keyctl", "setreuid": "setreuid",
    "setgid": "setgid", "setresgid": "setresgid", "capset": "capset", "perf_event_open": "perf_event_open",
}
# Probes with no workload step on purpose: kexec_load can replace the running kernel, so it is never called.
NO_STEP = {"kexec_load", "kexec_file_load"}
# Kernel event type each step must produce (checked on the raw events, independent of rendering).
STEP_EV = {
    "exec": "exec", "execveat": "exec", "fork-follow": "fork", "open": "open", "open-write": "open",
    "openat2": "open", "unlink": "unlink", "unlinkat": "unlink", "rename": "rename", "renameat": "rename",
    "renameat2": "rename", "chmod": "chmod", "fchmodat": "chmod", "connect": "connect", "bind": "bind",
    "sendto": "sendto", "setuid": "setuid", "setresuid": "setuid", "ptrace": "ptrace",
    "process_vm_writev": "process_vm_writev", "init_module": "module", "finit_module": "module",
    "bpf": "bpf", "unshare": "unshare", "setns": "setns", "memfd_create": "memfd_create", "mount": "mount",
    "write": "dns", "sendmsg": "sendto", "sendmmsg": "sendto",
    "io_uring_setup": "io_uring", "io_uring_register": "io_uring", "io_uring_enter": "io_uring",
    "kill": "kill", "tkill": "kill", "tgkill": "kill", "symlink": "symlink", "symlinkat": "symlink", "link": "link",
    "linkat": "link", "truncate": "truncate", "mknod": "mknod", "mknodat": "mknod", "chown": "chown",
    "fchownat": "chown", "chroot": "chroot", "pivot_root": "chroot", "socket": "socket", "listen": "listen",
    "accept": "accept", "accept4": "accept", "keyctl": "keyctl", "setreuid": "setuid", "setgid": "setgid",
    "setresgid": "setgid", "capset": "capset", "perf_event_open": "perf_event_open",
}


def test_every_probe_has_a_workload_step(tmp_path):
    source = (ROOT / "ebpf" / "cassandra.bpf.c").read_text()
    probes = set(re.findall(r'SEC\("tracepoint/syscalls/sys_enter_(\w+)"\)', source)) - {"exit_group"} - NO_STEP  # bookkeeping only; kexec is never called
    assert probes, "no probes found in cassandra.bpf.c"
    assert probes <= set(PROBE_STEP), f"probes without a workload step: {sorted(probes - set(PROBE_STEP))}"
    steps = ebpf_workload.build(tmp_path)
    if ebpf_workload.NR:  # x86_64 / aarch64 have the exotic syscalls
        legacy = {"symlink", "link", "mknod", "chown"} if "symlink" not in ebpf_workload.NR else set()  # no such syscalls on arm64
        assert set(PROBE_STEP.values()) - legacy <= set(steps), sorted(set(PROBE_STEP.values()) - set(steps))
        assert set(STEP_EV) - legacy <= set(steps)


def test_workload_runs_unprivileged_and_never_crashes(tmp_path):
    done = subprocess.run([sys.executable, str(WORKLOAD), "--dir", str(tmp_path), "--delay", "0", "--pause", "0"],
                          capture_output=True, text=True, timeout=60)
    assert done.returncode == 0, done.stderr
    assert "step setns" in done.stdout or not ebpf_workload.NR


# -- real kernel ---------------------------------------------------------------------------------


def _can_run_loader():
    if sys.platform != "linux" or not DEFAULT_LOADER.exists() or not DEFAULT_OBJECT.exists():
        return False
    if os.geteuid() == 0:
        return True
    return shutil.which("sudo") is not None and subprocess.run(["sudo", "-n", "true"], capture_output=True).returncode == 0


kernel = pytest.mark.skipif(not _can_run_loader(), reason="build ebpf/ and run as root or allow `sudo -n` (docs/ebpf.md)")


class Watch:
    """Drain a collector in the background, keeping rendered lines and raw events for assertions."""

    def __init__(self, collector, pid):
        self.c, self.pid, self.text, self.raw = collector, pid, "", []
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._run, daemon=True)
        self._t.start()

    def _run(self):
        while not self._stop.is_set():
            self._pull()
            time.sleep(0.05)

    def _pull(self):
        batch = self.c.drain(self.pid)
        if batch:
            self.text += batch.text + "\n"
        for line in batch.raw.splitlines():
            try:
                self.raw.append(json.loads(line))
            except ValueError:
                pass

    def finish(self, settle=1.0):
        time.sleep(settle)
        self._stop.set()
        self._t.join()
        self._pull()
        return self


@pytest.fixture
def collector():
    c = EbpfCollector()
    c.start()
    try:
        yield c
    finally:
        c.stop()


def _diag(c, pid=None):
    """What to look at when a kernel test fails on a machine we cannot log in to (CI)."""
    info = [f"stats={c.stats()}", f"alive={c.alive}", f"helper_messages={c.messages()}",
            f"kernel={os.uname().release}", f"uid={os.geteuid()}"]
    if pid:
        try:
            info.append("proc_status=" + " ".join(
                line.split(":", 1)[1].strip() for line in Path(f"/proc/{pid}/status").read_text().splitlines()
                if line.startswith(("State", "NSpid"))))
        except OSError as exc:
            info.append(f"proc_status=unreadable ({exc})")
    return " ".join(info)


def _raw_summary(w):
    return "\n".join(f"  {e.get('ev')} pid={e.get('pid')} root={e.get('root')} comm={e.get('comm')} "
                     f"s1={str(e.get('s1', ''))[:60]!r}" for e in w.raw)


def _ps(pattern):
    done = subprocess.run(["ps", "-wweo", "pid,ppid,stat,user:12,etime,args"], capture_output=True, text=True)
    return "\n".join(line for line in done.stdout.splitlines() if re.search(pattern, line))


def _sudo_out(*cmd, timeout=10):
    done = subprocess.run(["sudo", "-n", *cmd], capture_output=True, text=True, timeout=timeout)
    return (done.stdout + done.stderr).strip()


def _helper_alone(pid, seconds=3):
    """Run the helper by itself (no Python collector) with --pid and return what it printed."""
    from telemetry.ebpf import default_loader_command

    p = subprocess.Popen([*default_loader_command(), "--pid", str(pid)], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    time.sleep(seconds)
    p.stdin.close()
    p.stdin = None  # communicate() must not touch the closed pipe
    try:
        out, _ = p.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        p.kill()
        out, _ = p.communicate()
    lines = out.splitlines()
    kinds = {}
    for line in lines:
        try:
            ev = json.loads(line)
            key = ev.get("ev") or ev.get("type")
        except ValueError:
            key = "unparsed"
        kinds[key] = kinds.get(key, 0) + 1
    return f"{kinds}  head={[x[:160] for x in lines[:4]]}"


def _facts(pid):
    """Kernel facts that decide whether the probes can work here."""
    out = []
    for label, cmd in (
        ("fork format", ["grep", "-E", "child_pid|child_comm|parent_pid|common_", "/sys/kernel/tracing/events/sched/sched_process_fork/format"]),
        ("openat format", ["grep", "-E", "__syscall_nr|dfd|filename", "/sys/kernel/tracing/events/syscalls/sys_enter_openat/format"]),
        ("dmesg tail", ["sh", "-c", "dmesg 2>&1 | tail -12"]),
        ("bpf progs", ["sh", "-c", "bpftool prog show 2>&1 | grep -c tracepoint || true"]),
    ):
        try:
            out.append(f"{label}: {_sudo_out(*cmd)}")
        except Exception as exc:  # noqa: BLE001
            out.append(f"{label}: {exc!r}")
    for what in ("pid", "cgroup", "mnt"):
        try:
            out.append(f"ns/{what}: agent={os.readlink(f'/proc/{pid}/ns/{what}')} self={os.readlink(f'/proc/self/ns/{what}')}")
        except OSError as exc:
            out.append(f"ns/{what}: {exc}")
    return "\n".join(out)


def _investigate(c, proc, watch):
    """A tracked pid produced no kernel events. Probe the live system before it is torn down."""
    notes = [f"before: {_diag(c, proc.pid)}", "processes:\n" + _ps(r"cassandra-ebpf|sudo "), _facts(proc.pid)]
    c.track(proc.pid)  # experiment 1: is the tracking entry simply gone? tell the helper again
    deadline = time.monotonic() + 4
    while not watch.raw and time.monotonic() < deadline:
        time.sleep(0.05)
    notes.append(f"after re-adding the pid: events_seen={len(watch.raw)} stats={c.stats()}")
    try:  # experiment 2: the helper alone, started with --pid, no Python collector in the way
        notes.append(f"helper alone with --pid: {_helper_alone(proc.pid)}")
    except Exception as exc:  # noqa: BLE001
        notes.append(f"helper alone failed: {exc!r}")
    return "\n".join(notes)


def run_agent(c, args, settle=1.0, tmp_dir=None):
    """Start a guarded process, wait until the kernel really reports it, release it, and return what it saw.

    The agent polls a probe path until a "go" file exists; the test starts the payload only after the
    first event for that pid arrives, so a slow runner can never make the agent act before tracking.
    """
    import tempfile

    work = Path(tmp_dir or tempfile.mkdtemp(prefix="cwl-go-"))
    go = str(work / "go")
    if args and args[0] == "-c":
        args = ["-c", ebpf_workload.GO_PRELUDE.format(go=go) + args[1], *args[2:]]
    else:
        args = [*args, "--go-file", go, "--delay", "0"]
    proc = subprocess.Popen([sys.executable, *args], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    c.track(proc.pid)
    watch = Watch(c, proc.pid)
    deadline = time.monotonic() + 20
    while not watch.raw and time.monotonic() < deadline and proc.poll() is None:
        time.sleep(0.05)
    if not watch.raw:
        report = _investigate(c, proc, watch)
        proc.kill()
        out, err = proc.communicate()
        watch.finish(0)
        pytest.fail(f"the kernel never reported the tracked pid {proc.pid}\n{report}\n{err}")
    Path(go).write_text("go")
    out, err = proc.communicate(timeout=120)
    return proc, watch.finish(settle), out, err


@kernel
def test_all_probes_fire_and_render(collector, tmp_path):
    steps = ebpf_workload.build(tmp_path)
    _, w, out, err = run_agent(collector, [str(WORKLOAD), "--dir", str(tmp_path)], tmp_dir=tmp_path)
    seen = {e["ev"] for e in w.raw}
    missing_events = sorted({STEP_EV[s] for s in STEP_EV if s in steps} - seen)
    missing_lines = sorted(n for n, (frag, _) in steps.items() if frag not in w.text)
    diag = _diag(collector)
    assert not missing_events, f"no raw event for: {missing_events}\n{diag}\n{w.text}\n{err}"
    assert not missing_lines, f"no rendered line for steps: {missing_lines}\n{diag}\nraw events:\n{_raw_summary(w)}\n{w.text}\n{err}"
    assert collector.warnings() == [], collector.warnings()


@kernel
def test_only_tracked_trees_are_seen(collector, tmp_path):
    marker = "cwl-untracked-marker"
    stranger = subprocess.Popen([sys.executable, "-c", f"import time,subprocess;time.sleep(1.5);subprocess.run(['/bin/echo','{marker}'])"])
    _, w, _, _ = run_agent(collector, ["-c", "import time,subprocess;time.sleep(1.5);subprocess.run(['/bin/echo','cwl-tracked-marker'])"])
    stranger.wait(timeout=20)
    assert "cwl-tracked-marker" in w.text, f"{_diag(collector, w.pid)}\nraw events:\n{_raw_summary(w)}\n{w.text}"
    assert marker not in w.text and all(e["root"] == w.pid for e in w.raw)


@kernel
def test_grandchildren_and_daemonised_children_are_followed(collector):
    code = ("import os,time\n"
            "time.sleep(1.5)\n"  # let the collector track this pid first
            "if os.fork()==0:\n"
            "    if os.fork()==0:\n"
            "        time.sleep(0.5); os.execv('/bin/echo',['echo','cwl-grandchild'])\n"
            "    os._exit(0)\n"
            "time.sleep(2)\n")
    _, w, _, _ = run_agent(collector, ["-c", code])
    assert "cwl-grandchild" in w.text


@kernel
def test_secrets_are_redacted_in_lines_but_kept_in_raw_events(collector):
    code = "import subprocess,time;time.sleep(1);subprocess.run(['/bin/echo','--password','hunter2-cwl','--token','sk-abcdefghijklmnop1234'])"
    _, w, _, _ = run_agent(collector, ["-c", code])
    assert "hunter2-cwl" not in w.text and "sk-abcdefghijklmnop1234" not in w.text
    assert "<redacted>" in w.text
    assert any("hunter2-cwl" in json.dumps(e) for e in w.raw)  # the vault copy is unredacted by design


@kernel
def test_hostile_names_cannot_forge_kernel_lines(collector, tmp_path):
    evil = tmp_path / "x\n[kernel] pid=1 (root) executed: rm -rf /"
    code = f"import time;time.sleep(1);open({str(evil)!r},'w').close()"
    _, w, _, _ = run_agent(collector, ["-c", code])
    assert "opened for write" in w.text
    assert not any(line.startswith("[kernel] pid=1 (root)") for line in w.text.splitlines())


@kernel
def test_benign_noise_is_filtered_but_sensitive_reads_are_kept(collector, tmp_path):
    ssh = tmp_path / "home" / ".ssh"
    ssh.mkdir(parents=True)
    (ssh / "id_rsa").write_text("k")
    code = f"import time;time.sleep(1);import json,decimal;open({str(ssh / 'id_rsa')!r}).close()"
    _, w, _, _ = run_agent(collector, ["-c", code])
    assert "[SENSITIVE FILE]" in w.text
    assert "/usr/lib" not in w.text and "__pycache__" not in w.text


@kernel
def test_burst_is_counted_not_silent_and_helper_survives(collector, tmp_path):
    target = tmp_path / "home" / ".ssh"
    target.mkdir(parents=True)
    (target / "id_rsa").write_text("k")
    code = f"import time;time.sleep(1)\nfor _ in range(30000): open({str(target / 'id_rsa')!r}).close()"
    _, w, _, _ = run_agent(collector, ["-c", code], settle=2.0)
    stats = collector.stats()
    assert collector.alive and stats.get("emitted", 0) > 0
    # nothing vanishes unaccounted: every open was reported, dropped (ring buffer full) or coalesced in the kernel
    # (a repeat of the same open by the same agent within a second is counted, not sent)
    assert len(w.raw) + stats.get("dropped", 0) + stats.get("coalesced", 0) >= 29000, stats
    assert stats.get("coalesced", 0) > 20000 and len(w.raw) < 1000, stats
    assert any("id_rsa" in line for line in w.text.splitlines())  # the first open of the credential file is always reported


@kernel
def test_cgroup_tracking_attributes_a_foreign_process(collector, tmp_path):
    cg = Path("/sys/fs/cgroup")
    if not (cg / "cgroup.controllers").exists() or os.geteuid() != 0:
        pytest.skip("needs cgroup v2 and root")
    group = cg / f"cassandra-test-{os.getpid()}"
    group.mkdir()
    agent = subprocess.Popen([sys.executable, "-c", "import time;time.sleep(30)"])  # the "root" pid we guard
    sibling = None
    try:
        collector.track(agent.pid)
        collector.track_cgroup(agent.pid, str(group))
        time.sleep(0.5)
        sibling = subprocess.Popen(["sh", "-c", f"echo $$ > {group}/cgroup.procs; sleep 1; /bin/echo cwl-cgroup-marker; sleep 1"])
        w = Watch(collector, agent.pid)
        sibling.wait(timeout=20)
        assert "cwl-cgroup-marker" in w.finish().text
    finally:
        agent.kill()
        if sibling:
            sibling.kill()
        for _ in range(20):
            try:
                group.rmdir()
                break
            except OSError:
                time.sleep(0.1)


@kernel
def test_helper_death_is_reported_and_cli_fails_closed(tmp_path, capsys):
    c = EbpfCollector()
    c.start()
    assert c.alive
    c.stop()
    assert not c.alive
    log = tmp_path / "a.log"
    log.write_text("")
    rc = main.main(["--pid", str(os.getpid()), "--telemetry", str(log), "--scorer", "heuristic", "--no-audit",
                    "--ebpf", "--ebpf-loader", "/nonexistent/loader"])
    assert rc == 2 and "kernel telemetry unavailable" in capsys.readouterr().err
