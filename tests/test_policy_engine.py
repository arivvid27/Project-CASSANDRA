"""The policy engine on a real kernel: Tetragon TracingPolicies compiled and loaded as sensors.

Root only (skipped otherwise). One helper is shared by every test in this file; each test loads its own
policy, runs an agent, and unloads the policy, which also exercises policies as independent sensors.
"""
import itertools
import os
import shutil
import signal
import socket
import subprocess
import sys
import textwrap
import time
from pathlib import Path

import psutil
import pytest

from telemetry import policy_wire as w
from telemetry import tracing_policy as tp
from telemetry.ebpf import EbpfCollector

ROOT = Path(__file__).resolve().parent.parent
HELPER = ROOT / "ebpf" / "build" / "cassandra-ebpf"
POLICY_OBJ = ROOT / "ebpf" / "build" / "cassandra-policy.bpf.o"

needs_root = pytest.mark.skipif(
    os.geteuid() != 0 or not HELPER.exists() or not POLICY_OBJ.exists(), reason="needs root and a built ebpf/"
)


def _wait(condition, timeout=8.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        value = condition()
        if value:
            return value
        time.sleep(0.05)
    return condition()


class Engine:
    def __init__(self):
        self.collector = EbpfCollector([str(HELPER)])
        self.collector.start()
        self.events: list[dict] = []
        self.collector.listeners.append(lambda root, ev: self.events.append(ev))
        self.ids = itertools.count(1)
        self.bits = itertools.count(0)
        self.loaded: list[str] = []
        self.hook_funcs: dict[int, str] = {}

    def context(self, node=False):
        return tp.Context(lambda: next(self.ids), lambda: next(self.bits), tp.host_namespace_inode, node)

    def load(self, text, node=False):
        """Compile and load every policy in ``text``. Returns (policies, {func: (ok, reason)})."""
        policies = tp.compile_text(textwrap.dedent(text), self.context(node), "test")
        results = {}
        for pol in policies:
            for hook in pol.hooks:
                ok, why = self.collector.load_hook(pol.name, hook.func, hook.blob(), hook.hook.hook_id)
                results[hook.func] = (ok, why)
                self.hook_funcs[hook.hook.hook_id] = hook.func
            for bit, pids in pol.follow_seeds:
                for pid in pids:
                    self.collector.follow_add(bit, pid)
            self.loaded.append(pol.name)
        return policies, results

    def unload_all(self):
        for name in self.loaded:
            self.collector.unload_policy(name)
        self.loaded.clear()

    def of(self, func, **where):
        out = []
        for e in self.events:
            if e.get("ev") != "policy" or self.hook_funcs.get(e.get("hook")) != func:
                continue
            args = {a["i"]: a for a in e.get("args", [])}
            if all(args.get(i, {}).get("v") == v for i, v in where.items()):
                out.append(e)
        return out

    def run(self, code, wait=0.6):
        """Run ``code`` in a fresh guarded agent; returns (output, returncode or "stopped")."""
        script = "import os,sys,time\nsys.stdin.readline()\n" + textwrap.dedent(code)
        child = subprocess.Popen([sys.executable, "-c", script], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.STDOUT, text=True)
        self.collector.track(child.pid)
        time.sleep(wait)
        child.stdin.write("\n")
        child.stdin.flush()
        stopped = False
        try:
            out, _ = child.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            stopped = any(psutil.Process(child.pid).status() == psutil.STATUS_STOPPED for _ in [0])
            os.kill(child.pid, signal.SIGCONT)
            os.kill(child.pid, signal.SIGKILL)
            out, _ = child.communicate(timeout=10)
        time.sleep(0.8)  # the helper's events arrive on another thread
        self.last_pid = child.pid
        return out, ("stopped" if stopped else child.returncode)


@pytest.fixture(scope="module")
def engine():
    e = Engine()
    yield e
    e.collector.stop()


@pytest.fixture(autouse=True)
def clean(request):
    yield
    if "engine" in request.fixturenames:
        eng = request.getfixturevalue("engine")
        eng.unload_all()
        eng.events.clear()


FILE_POLICY = """
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata: {name: %(name)s}
spec:
  kprobes:
  - call: security_file_permission
    syscall: false
    args:
    - {index: 0, type: file}
    - {index: 1, type: int}
    selectors:
    - matchArgs:
      - {index: 0, operator: %(op)s, values: %(values)s}
"""


def file_policy(name, op, values, extra=""):
    text = FILE_POLICY % {"name": name, "op": op, "values": values}
    if not extra:
        return text
    return text + textwrap.indent(textwrap.dedent(extra).strip("\n"), "      ") + "\n"


# -- compiler (no privilege needed) --------------------------------------------------------------


def _ctx():
    ids, bits = itertools.count(1), itertools.count(0)
    return tp.Context(lambda: next(ids), lambda: next(bits))


def test_layout_matches_the_helper():
    if os.geteuid() != 0 or not HELPER.exists():
        pytest.skip("needs root and a built ebpf/")
    c = EbpfCollector([str(HELPER)])
    c.start()
    try:
        assert w.check_layout(c.layout() or {}) == []
    finally:
        c.stop()


@pytest.mark.parametrize("snippet, why", [
    ("spec:\n  tracepoints: [{subsystem: sched, event: sched_process_exec}]", "tracepoints are not supported yet"),
    ("spec:\n  podSelector: {matchLabels: {app: x}}", "podSelector is not supported"),
    ("spec:\n  kprobes: [{call: tcp_connect, args: [{index: 0, type: skb}]}]", "argument type 'skb' is not supported"),
    ("spec:\n  kprobes: [{call: x, args: [{index: 0, type: int}], selectors: [{matchArgs: [{index: 0, operator: InMap, values: [a]}]}]}]", "InMap"),
    ("spec:\n  kprobes: [{call: x, args: [{index: 0, type: int}], selectors: [{matchActions: [{action: NotifyEnforcer}]}]}]", "not supported"),
    ("spec:\n  kprobes: [{call: x, args: [{index: 0, type: int}], selectors: [{matchArgs: [{index: 0, operator: Prefix, values: ['1']}]}]}]", "does not apply to a int"),
    ("spec:\n  kprobes: [{call: x, args: [{index: 7, type: int}]}]", "reads function arguments 0 to 5"),
    ("spec:\n  kprobes: [{call: x, return: true, args: [{index: 0, type: int}], selectors: [{matchActions: [{action: Override, argError: -1}]}]}]", "Override cannot be combined"),
    ("spec:\n  kprobes: [{call: x, args: [{index: 0, type: string}], selectors: [{matchArgs: [{index: 0, operator: Equal, values: ['%s']}]}]}]" % ("a" * 200), "compares strings up to"),
    ("spec: {}", "defines no kprobes"),
])
def test_what_cannot_be_honoured_is_refused_with_a_reason(snippet, why):
    text = "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata: {name: t}\n" + snippet
    with pytest.raises(tp.TracingPolicyError, match=why):
        tp.compile_text(text, _ctx(), "t.yaml")


def test_a_syscall_name_is_resolved_for_this_architecture_and_flags_are_set():
    (pol,) = tp.compile_text("""
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata: {name: t}
spec:
  kprobes:
  - call: sys_write
    syscall: true
    args: [{index: 0, type: fd}, {index: 1, type: char_buf, sizeArgIndex: 3}, {index: 2, type: size_t}]
""", _ctx())
    hook = pol.hooks[0]
    assert hook.func == tp.SYSCALL_PREFIX + "sys_write"
    assert hook.hook.flags & w.PF_SYSCALL
    assert [a.type for a in hook.hook.args] == [w.PA_FD, w.PA_CHARBUF, w.PA_UINT]
    assert hook.hook.args[1].size_idx == 2  # sizeArgIndex counts from 1


def test_long_value_lists_are_split_without_changing_what_they_mean():
    values = [f"/etc/file{i}" for i in range(40)]
    base = "apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata: {name: t}\nspec:\n  kprobes:\n  - call: security_file_permission\n    args: [{index: 0, type: file}]\n    selectors:\n    - matchArgs: [{index: 0, operator: %s, values: %s}]\n"
    (plain,) = tp.compile_text(base % ("Prefix", values), _ctx())
    assert len(plain.hooks[0].hook.selectors) == 3  # any chunk may match: one selector each
    (negated,) = tp.compile_text(base % ("NotPrefix", values), _ctx())
    sels = negated.hooks[0].hook.selectors
    assert len(sels) == 1 and len(sels[0].matches) == 3  # every chunk must hold: all in one selector
    too_many = [f"/etc/file{i}" for i in range(200)]
    with pytest.raises(tp.TracingPolicyError, match="selectors after expanding"):
        tp.compile_text(base % ("Prefix", too_many), _ctx())


def test_lists_expand_a_call_into_one_hook_per_syscall():
    (pol,) = tp.compile_text("""
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata: {name: t}
spec:
  lists:
  - {name: writes, type: syscalls, values: [sys_write, sys_pwrite64]}
  kprobes:
  - call: "list:writes"
    args: [{index: 0, type: fd}]
""", _ctx())
    assert [h.func for h in pol.hooks] == [tp.SYSCALL_PREFIX + "sys_write", tp.SYSCALL_PREFIX + "sys_pwrite64"]
    assert len({h.hook.hook_id for h in pol.hooks}) == 2


# -- observing -------------------------------------------------------------------------------------


@needs_root
def test_a_selector_reports_only_the_calls_that_match(engine, tmp_path):
    target = tmp_path / "wanted.txt"
    other = tmp_path / "other.txt"
    target.write_text("x")
    other.write_text("y")
    _, res = engine.load(file_policy("only-wanted", "Equal", [str(target)]))
    assert res["security_file_permission"] == (True, "")
    engine.run(f"open({str(other)!r}).read(); open({str(target)!r}).read()")
    hits = engine.of("security_file_permission")
    assert hits and all(e["args"][0]["v"] == str(target) for e in hits)
    ev = hits[0]
    assert ev["args"][0]["t"] == "file" and ev["args"][1]["t"] == "int"
    assert ev["root"] == engine.last_pid and ev["comm"] == "python"
    # the process context rides on every event
    assert ev["caps"]["effective"] and ev["ns"]["mnt"] and ev["ppid"] == os.getpid() and ev["auid"] in (0xFFFFFFFF, 0, 1000)


@needs_root
@pytest.mark.parametrize("op, values, name, expect", [
    ("Prefix", ["/zzz-not-here/", "{dir}/"], "a.txt", True),
    ("Postfix", [".log", "a.txt"], "a.txt", True),
    ("Postfix", [".log"], "a.txt", False),
    ("NotEqual", ["{dir}/other"], "a.txt", True),
    ("NotPrefix", ["{dir}/"], "a.txt", False),
    ("Equal", ["{dir}/a.txt "], "a.txt", False),
])
def test_string_operators(engine, tmp_path, op, values, name, expect):
    (tmp_path / name).write_text("x")
    values = [v.format(dir=tmp_path) for v in values]
    engine.load(file_policy("ops", op, values))
    engine.run(f"open({str(tmp_path / name)!r}).read()")
    seen = [e for e in engine.of("security_file_permission") if e["args"][0]["v"] == str(tmp_path / name)]
    assert bool(seen) == expect


@needs_root
def test_more_than_sixteen_values_still_match(engine, tmp_path):
    f = tmp_path / "late"
    f.write_text("x")
    values = [f"/nonexistent/prefix{i}/" for i in range(30)] + [str(tmp_path) + "/"]
    engine.load(file_policy("many", "Prefix", values))
    engine.run(f"open({str(f)!r}).read()")
    assert any(e["args"][0]["v"] == str(f) for e in engine.of("security_file_permission"))


@needs_root
def test_a_syscall_hook_reads_user_memory_and_integers(engine, tmp_path):
    engine.load(f"""
    apiVersion: cilium.io/v1alpha1
    kind: TracingPolicy
    metadata: {{name: openat}}
    spec:
      kprobes:
      - call: sys_openat
        syscall: true
        args:
        - {{index: 0, type: int}}
        - {{index: 1, type: string}}
        - {{index: 2, type: int}}
        selectors:
        - matchArgs:
          - {{index: 1, operator: Postfix, values: ["/needle.txt"]}}
          - {{index: 2, operator: Mask, values: ["0x40"]}}
    """)
    engine.run(f"open({str(tmp_path / 'needle.txt')!r}, 'w').write('x'); open({str(tmp_path / 'needle.txt')!r}).read()")
    hits = engine.of(tp.SYSCALL_PREFIX + "sys_openat")
    assert len(hits) == 1, hits  # only the open that created the file (O_CREAT = 0x40)
    a = {x["i"]: x for x in hits[0]["args"]}
    assert a[0]["v"] == -100 and a[1]["v"] == str(tmp_path / "needle.txt") and a[2]["v"] & 0x40


@needs_root
def test_a_return_probe_sees_the_result_and_the_saved_arguments(engine, tmp_path):
    engine.load("""
    apiVersion: cilium.io/v1alpha1
    kind: TracingPolicy
    metadata: {name: failed-opens}
    spec:
      kprobes:
      - call: sys_openat
        syscall: true
        return: true
        args:
        - {index: 1, type: string}
        returnArg: {index: 0, type: int}
        selectors:
        - matchReturnArgs:
          - {index: 0, operator: Equal, values: ["-2"]}
          matchArgs:
          - {index: 1, operator: Postfix, values: ["/missing-file"]}
    """)
    engine.run(f"""
    try: open({str(tmp_path / 'missing-file')!r})
    except OSError: pass
    open({str(tmp_path / 'present')!r}, 'w').close()
    """)
    hits = engine.of(tp.SYSCALL_PREFIX + "sys_openat")
    assert len(hits) == 1
    assert hits[0]["ret"] == -2 and hits[0]["args"][0]["v"] == str(tmp_path / "missing-file")


@needs_root
def test_an_fd_argument_is_shown_as_the_path_it_refers_to(engine, tmp_path):
    out = tmp_path / "out.txt"
    engine.load(f"""
    apiVersion: cilium.io/v1alpha1
    kind: TracingPolicy
    metadata: {{name: writes}}
    spec:
      kprobes:
      - call: sys_write
        syscall: true
        args:
        - {{index: 0, type: fd}}
        - {{index: 1, type: char_buf, sizeArgIndex: 3}}
        - {{index: 2, type: size_t}}
        selectors:
        - matchArgs:
          - {{index: 0, operator: Equal, values: ["{out}"]}}
    """)
    engine.run(f"f = open({str(out)!r}, 'w'); f.write('top secret'); f.flush(); f.close()")
    (hit,) = engine.of(tp.SYSCALL_PREFIX + "sys_write")[:1]
    a = {x["i"]: x for x in hit["args"]}
    assert a[0]["v"] == str(out) and a[1]["v"] == "top secret" and a[2]["v"] == 10


@needs_root
def test_binary_capability_and_pid_filters(engine, tmp_path):
    f = tmp_path / "f"
    f.write_text("x")
    cat = os.path.realpath(shutil.which("cat"))
    engine.load(file_policy("bins", "Equal", [str(f)], extra=f"""
      matchBinaries:
      - {{operator: In, values: ["{cat}"]}}
    """))
    engine.run(f"import subprocess; open({str(f)!r}).read(); subprocess.run(['cat', {str(f)!r}])")
    hits = engine.of("security_file_permission")
    assert hits and all(e["comm"] == "cat" for e in hits)
    engine.unload_all()
    engine.events.clear()
    engine.load(file_policy("caps", "Equal", [str(f)], extra="""
      matchCapabilities:
      - {type: Effective, operator: NotIn, values: ["CAP_SYS_ADMIN"]}
    """))
    engine.run(f"open({str(f)!r}).read()")
    assert not engine.of("security_file_permission")  # the agent is root and has it
    engine.unload_all()
    engine.load(file_policy("caps2", "Equal", [str(f)], extra="""
      matchCapabilities:
      - {type: Effective, operator: In, values: ["CAP_SYS_ADMIN"]}
    """))
    engine.run(f"open({str(f)!r}).read()")
    assert engine.of("security_file_permission")


@needs_root
def test_pid_selectors_with_and_without_following_forks(engine, tmp_path):
    f = tmp_path / "f"
    f.write_text("x")
    code = f"import subprocess; open({str(f)!r}).read(); subprocess.run(['cat', {str(f)!r}])"
    # the pid is not known until the agent starts, so start it first and load while it waits
    script = "import sys\nsys.stdin.readline()\n" + code
    for follow, expect_child in ((False, False), (True, True)):
        engine.events.clear()
        child = subprocess.Popen([sys.executable, "-c", script], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
        engine.collector.track(child.pid)
        engine.load(f"""
        apiVersion: cilium.io/v1alpha1
        kind: TracingPolicy
        metadata: {{name: pids-{int(follow)}}}
        spec:
          kprobes:
          - call: security_file_permission
            args: [{{index: 0, type: file}}]
            selectors:
            - matchPIDs:
              - {{operator: In, followForks: {str(follow).lower()}, values: [{child.pid}]}}
              matchArgs:
              - {{index: 0, operator: Equal, values: ["{f}"]}}
        """)
        time.sleep(0.5)
        child.stdin.write("\n")
        child.stdin.flush()
        child.communicate(timeout=15)
        time.sleep(0.8)
        comms = {e["comm"] for e in engine.of("security_file_permission")}
        assert "python" in comms
        assert ("cat" in comms) == expect_child, (follow, comms)
        engine.unload_all()


# -- enforcing --------------------------------------------------------------------------------------


@needs_root
def test_sigkill_ends_the_process_before_it_can_use_the_result(engine, tmp_path):
    f = tmp_path / "forbidden"
    f.write_text("x")
    engine.load(file_policy("kill", "Equal", [str(f)], extra="""
      matchActions:
      - {action: Sigkill}
    """))
    out, rc = engine.run(f"open({str(f)!r}).read(); print('survived')")
    assert rc == -signal.SIGKILL and "survived" not in out
    hit = engine.of("security_file_permission")[0]
    assert hit["acted"] & w.ACT_SIGKILL


@needs_root
def test_signal_stops_the_process(engine, tmp_path):
    f = tmp_path / "forbidden"
    f.write_text("x")
    engine.load(file_policy("stop", "Equal", [str(f)], extra="""
      matchActions:
      - {action: Signal, argSig: 19}
    """))
    out, rc = engine.run(f"open({str(f)!r}).read(); print('survived')")
    assert rc == "stopped" and "survived" not in out


@needs_root
def test_override_makes_the_call_fail_with_the_given_error(engine, tmp_path):
    f = tmp_path / "forbidden"
    f.write_text("x")
    _, res = engine.load(f"""
    apiVersion: cilium.io/v1alpha1
    kind: TracingPolicy
    metadata: {{name: deny-open}}
    spec:
      kprobes:
      - call: security_file_open
        syscall: false
        args:
        - {{index: 0, type: file}}
        selectors:
        - matchArgs:
          - {{index: 0, operator: Equal, values: ["{f}"]}}
          matchActions:
          - {{action: Override, argError: -13}}
    """)
    assert res["security_file_open"] == (True, "")
    out, rc = engine.run(f"""
    try:
        open({str(f)!r}).read(); print('opened')
    except PermissionError as e:
        print('refused', e.errno)
    """)
    assert "refused 13" in out and rc == 0


@needs_root
def test_override_on_a_function_the_kernel_will_not_let_us_hook_says_why(engine):
    _, res = engine.load("""
    apiVersion: cilium.io/v1alpha1
    kind: TracingPolicy
    metadata: {name: bad-override}
    spec:
      kprobes:
      - call: vfs_read
        syscall: false
        args: [{index: 0, type: file}]
        selectors:
        - matchActions: [{action: Override, argError: -1}]
    """)
    ok, why = res["vfs_read"]
    assert not ok and "vfs_read" in why


@needs_root
def test_nopost_and_rate_limit_quiet_the_events_not_the_actions(engine, tmp_path):
    f = tmp_path / "f"
    f.write_text("x")
    engine.load(file_policy("quiet", "Equal", [str(f)], extra="""
      matchActions:
      - {action: NoPost}
    """))
    engine.run(f"open({str(f)!r}).read()")
    assert not engine.of("security_file_permission")
    engine.unload_all()
    engine.load(file_policy("limited", "Equal", [str(f)], extra="""
      matchActions:
      - {action: Post, rateLimit: "30s"}
    """))
    engine.run(f"[open({str(f)!r}).read() for _ in range(5)]")
    assert len(engine.of("security_file_permission")) == 1


@needs_root
def test_the_first_matching_selector_decides(engine, tmp_path):
    f = tmp_path / "f"
    f.write_text("x")
    engine.load(f"""
    apiVersion: cilium.io/v1alpha1
    kind: TracingPolicy
    metadata: {{name: order}}
    spec:
      kprobes:
      - call: security_file_permission
        args: [{{index: 0, type: file}}]
        selectors:
        - matchArgs: [{{index: 0, operator: Equal, values: ["{f}"]}}]
          matchActions: [{{action: NoPost}}]
        - matchArgs: [{{index: 0, operator: Prefix, values: ["{tmp_path}"]}}]
    """)
    engine.run(f"open({str(f)!r}).read(); open({str(tmp_path / 'g')!r}, 'w').write('y')")
    paths = {e["args"][0]["v"] for e in engine.of("security_file_permission")}
    assert str(f) not in paths and str(tmp_path / "g") in paths


# -- the network --------------------------------------------------------------------------------------

NETWORK = """
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata: {name: network}
spec:
  kprobes:
  - call: tcp_connect
    syscall: false
    args: [{index: 0, type: sock}]
    selectors:
    - matchArgs:
      - {index: 0, operator: DAddr, values: ["127.0.0.0/8"]}
      - {index: 0, operator: DPort, values: ["%(port)d"]}
  - call: tcp_sendmsg
    syscall: false
    args: [{index: 0, type: sock}, {index: 2, type: int}]
    selectors:
    - matchArgs:
      - {index: 0, operator: DPort, values: ["%(port)d"]}
  - call: tcp_close
    syscall: false
    args: [{index: 0, type: sock}]
    selectors:
    - matchArgs:
      - {index: 0, operator: DPort, values: ["%(port)d"]}
"""


@needs_root
def test_network_events_carry_the_connection_and_its_byte_counts(engine):
    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen()
    port = server.getsockname()[1]
    engine.load(NETWORK % {"port": port})
    engine.run(f"""
    import socket
    s = socket.create_connection(('127.0.0.1', {port}))
    s.sendall(b'hello world')
    time.sleep(0.2)
    s.close()
    """)
    server.close()
    (connect,) = engine.of("tcp_connect")[:1]
    sock = connect["args"][0]
    assert sock["t"] == "sock" and sock["daddr"] == "127.0.0.1" and sock["dport"] == port
    assert sock["family"] == 2 and sock["protocol"] == 6
    sends = engine.of("tcp_sendmsg")
    assert sends and sends[0]["args"][1]["v"] == 11
    close = engine.of("tcp_close")[0]["args"][0]
    assert close["bytes_sent"] >= 11


@needs_root
def test_sockaddr_and_socket_operators(engine):
    engine.load("""
    apiVersion: cilium.io/v1alpha1
    kind: TracingPolicy
    metadata: {name: sockaddr}
    spec:
      kprobes:
      - call: security_socket_connect
        syscall: false
        args:
        - {index: 1, type: sockaddr}
        selectors:
        - matchArgs:
          - {index: 1, operator: DAddr, values: ["203.0.113.0/24"]}
          - {index: 1, operator: DPort, values: ["443"]}
    """)
    engine.run("""
    import socket
    s = socket.socket(); s.settimeout(0.3)
    try: s.connect(('203.0.113.9', 443))
    except OSError: pass
    try: s.connect(('127.0.0.1', 1))
    except OSError: pass
    """)
    hits = engine.of("security_socket_connect")
    assert len(hits) >= 1
    a = hits[0]["args"][0]
    assert a["t"] == "sockaddr" and a["addr"] == "203.0.113.9" and a["port"] == 443 and a["family"] == 2


# -- policies are separate sensors ----------------------------------------------------------------------


@needs_root
def test_policies_load_and_unload_independently(engine, tmp_path):
    f = tmp_path / "f"
    f.write_text("x")
    engine.load(file_policy("first", "Equal", [str(f)]))
    _, bad = engine.load(file_policy("broken", "Equal", [str(f)]).replace("security_file_permission", "no_such_kernel_function_xyz"))
    ok, why = bad["no_such_kernel_function_xyz"]
    assert not ok and why  # this one failed to attach ...
    engine.run(f"open({str(f)!r}).read()")
    assert engine.of("security_file_permission")  # ... and the first was not disturbed
    assert engine.collector.unload_policy("first") == 1
    engine.events.clear()
    engine.run(f"open({str(f)!r}).read()")
    assert not engine.of("security_file_permission")  # removed: nothing fires any more
    engine.load(file_policy("first", "Equal", [str(f)]))  # and it can come back
    engine.run(f"open({str(f)!r}).read()")
    assert engine.of("security_file_permission")


@needs_root
def test_node_scope_sees_processes_that_are_not_guarded_agents(engine, tmp_path):
    f = tmp_path / "f"
    f.write_text("x")
    engine.load(file_policy("agents-only", "Equal", [str(f)]))
    subprocess.run(["cat", str(f)], check=True)  # not a guarded agent
    time.sleep(0.8)
    assert not engine.of("security_file_permission")
    engine.unload_all()
    node = []
    engine.collector.node_listeners.append(lambda ev, r: node.append(ev))
    engine.collector.set_node(100000)
    engine.load(file_policy("node-wide", "Equal", [str(f)]), node=True)
    subprocess.run(["cat", str(f)], check=True)
    time.sleep(0.8)
    # unguarded processes have root 0; the collector hands those to node listeners
    assert any(e.get("comm") == "cat" and e.get("ev") == "policy" for e in node)


@needs_root
def test_the_manager_end_to_end_enriches_enforces_and_reloads(engine, tmp_path):
    from telemetry import policy_runtime as pr

    f = tmp_path / "secret"
    f.write_text("x")
    pdir = tmp_path / "pol"
    pdir.mkdir()
    pfile = pdir / "p.yaml"
    pfile.write_text(file_policy("e2e", "Equal", [str(f)], extra="""
      matchActions:
      - {action: Sigkill}
    """).replace("syscall: false", "syscall: false\n    message: secret touched"))
    manager = pr.PolicyManager(engine.collector, [str(pdir)])
    engine.collector.enrich = manager.enrich
    try:
        manager.start()
        assert manager.loaded["e2e"].ok
        out, rc = engine.run(f"open({str(f)!r}).read(); print('survived')")
        assert rc == -signal.SIGKILL and "survived" not in out
        ev = next(e for e in engine.events if e.get("ev") == "policy" and e.get("policy") == "e2e")
        assert ev["denied"] and ev["actions"] == ["Sigkill"] and ev["message"] == "secret touched"
        assert ev["process"]["binary"] and ev["process"]["ancestors"]
        pfile.unlink()  # removing the file removes only its sensors
        manager.reload()
        assert "e2e" not in manager.loaded
        engine.events.clear()
        out, rc = engine.run(f"open({str(f)!r}).read(); print('survived')")
        assert rc == 0 and "survived" in out
    finally:
        engine.collector.enrich = None
        manager.stop()


@needs_root
def test_policy_events_lost_to_a_full_buffer_are_charged_to_the_agent(engine, tmp_path):
    """A burst that overflows the ring buffer must not vanish: every lost policy event is counted against the agent,
    which is what lets the supervisor freeze an agent whose evidence went missing."""
    f = tmp_path / "burst"
    f.write_text("x")
    engine.load(file_policy("burst", "Equal", [str(f)]))
    n = 30000
    engine.run(f"for _ in range({n}): open({str(f)!r}).read()", wait=0.6)
    time.sleep(2)
    delivered = len(engine.of("security_file_permission"))
    lost = sum(ringfull for ringfull, _limited in engine.collector.loss().get(engine.last_pid, [(0, 0)]) if isinstance((ringfull), int)) \
        if isinstance(engine.collector.loss().get(engine.last_pid, [(0, 0)])[0], tuple) else engine.collector.loss().get(engine.last_pid, (0, 0))[0]
    assert delivered + lost >= n  # nothing went missing unaccounted (each open raises at least one event)
    assert delivered > 0
