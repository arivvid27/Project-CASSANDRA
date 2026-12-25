"""Policy manager, process context and rendering. Nothing here needs root: the helper is faked."""
import os
import subprocess
import sys
import textwrap
from pathlib import Path

import pytest

import main as cli
from telemetry import ebpf as eb
from telemetry import policy_runtime as pr
from telemetry.process_context import ProcessCache, parse_cgroup

ROOT = Path(__file__).resolve().parent.parent

POLICY = """
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata: {name: %s}
spec:
  kprobes:
  - call: security_file_permission
    syscall: false
    message: touched a secret
    tags: [secrets]
    args:
    - {index: 0, type: file, label: path}
    selectors:
    - matchArgs: [{index: 0, operator: Equal, values: ["/etc/shadow"]}]
      matchActions: [{action: %s}]
"""


class FakeCollector:
    def __init__(self, fail_funcs=()):
        self.loaded, self.unloaded, self.follow = [], [], []
        self.fail = set(fail_funcs)
        self.enrich = None

    def load_hook(self, policy, func, blob, hook_id):
        if func in self.fail:
            return False, "no such function"
        self.loaded.append((policy, func, hook_id))
        return True, ""

    def unload_policy(self, name):
        self.unloaded.append(name)
        return 1

    def follow_add(self, bit, pid):
        self.follow.append(("add", bit, pid))

    def follow_clear(self, bit):
        self.follow.append(("clear", bit))


def write(d, name, policy="one", action="Sigkill"):
    f = d / name
    f.write_text(POLICY % (policy, action))
    return f


def test_a_directory_is_loaded_and_each_policy_is_its_own_sensor(tmp_path):
    tmp_path = tmp_path / "policies"
    tmp_path.mkdir()
    write(tmp_path, "a.yaml", "alpha")
    write(tmp_path, "b.yaml", "beta")
    (tmp_path / "notes.txt").write_text("ignored")
    c = FakeCollector()
    m = pr.PolicyManager(c, [str(tmp_path)])
    m.load_all()
    assert sorted(p for p, _f, _i in c.loaded) == ["alpha", "beta"]
    assert all(s.startswith(("alpha: running", "beta: running")) for s in m.status())


def test_a_policy_that_fails_does_not_stop_the_others(tmp_path):
    write(tmp_path, "a.yaml", "alpha")
    (tmp_path / "b.yaml").write_text((POLICY % ("beta", "Sigkill")).replace("security_file_permission", "missing_fn"))
    (tmp_path / "c.yaml").write_text("kind: TracingPolicy\nmetadata: {name: broken}\nspec: {kprobes: [{call: x, args: [{index: 0, type: skb}]}]}")
    c = FakeCollector(fail_funcs={"missing_fn"})
    m = pr.PolicyManager(c, [str(tmp_path)])
    m.load_all()
    assert [p for p, _f, _i in c.loaded] == ["alpha"]
    assert "beta" in c.unloaded  # a half-loaded policy is removed whole
    text = "\n".join(m.status())
    assert "alpha: running" in text and "beta: failed: missing_fn: no such function" in text and "not loaded" in text


def test_reload_applies_only_the_difference(tmp_path):
    a, b = write(tmp_path, "a.yaml", "alpha"), write(tmp_path, "b.yaml", "beta")
    c = FakeCollector()
    m = pr.PolicyManager(c, [str(tmp_path)])
    m.load_all()
    c.loaded.clear()
    m.reload()
    assert not c.loaded and not c.unloaded  # nothing changed, nothing touched
    a.write_text(POLICY % ("alpha", "Post"))
    b.unlink()
    write(tmp_path, "d.yaml", "delta")
    m.reload()
    assert sorted(c.unloaded) == ["alpha", "beta"]
    assert sorted(p for p, _f, _i in c.loaded) == ["alpha", "delta"]
    assert set(m.loaded) == {"alpha", "delta"}


def test_a_duplicate_policy_name_is_refused_not_replaced(tmp_path):
    write(tmp_path, "a.yaml", "same")
    write(tmp_path, "b.yaml", "same")
    c = FakeCollector()
    m = pr.PolicyManager(c, [str(tmp_path)])
    m.load_all()
    assert len(c.loaded) == 1 and any("already" in v for v in m.failures.values())


def test_follow_bits_are_seeded_and_given_back(tmp_path):
    f = tmp_path / "f.yaml"
    f.write_text("""
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata: {name: follow}
spec:
  kprobes:
  - call: security_file_permission
    args: [{index: 0, type: file}]
    selectors:
    - matchPIDs: [{operator: In, followForks: true, values: [4242]}]
""")
    c = FakeCollector()
    m = pr.PolicyManager(c, [str(f)])
    m.load_all()
    assert ("add", 0, 4242) in c.follow
    assert m.unload("follow")
    assert ("clear", 0) in c.follow and 0 in m._free_bits


def test_events_get_their_policy_message_and_enforcement(tmp_path):
    f = write(tmp_path, "a.yaml", "alpha")
    c = FakeCollector()
    m = pr.PolicyManager(c, [str(f)])
    m.load_all()
    hook_id = c.loaded[0][2]
    ev = {"ev": "policy", "pid": os.getpid(), "comm": "python", "hook": hook_id, "sel": 0, "acted": 1,
          "args": [{"i": 0, "t": "file", "v": "/etc/shadow"}]}
    m.enrich(ev)
    assert ev["policy"] == "alpha" and ev["function"] == "security_file_permission"
    assert ev["message"] == "touched a secret" and ev["tags"] == ["secrets"]
    assert ev["args"][0]["name"] == "path"
    assert ev["denied"] and ev["actions"] == ["Sigkill"] and ev["flag"]
    assert ev["process"]["binary"] and ev["process"]["ancestors"]
    r = eb.render(ev)
    assert r.flagged and "policy 'alpha'" in r.text and "path=/etc/shadow" in r.text
    assert "ENFORCED IN KERNEL: Sigkill" in r.text and "touched a secret" in r.text


def test_an_observing_policy_is_not_flagged_unless_it_says_so(tmp_path):
    f = write(tmp_path, "a.yaml", "alpha", "Post")
    c = FakeCollector()
    m = pr.PolicyManager(c, [str(f)])
    m.load_all()
    ev = {"ev": "policy", "pid": 1, "comm": "x", "hook": c.loaded[0][2], "sel": 0, "acted": 0, "args": []}
    m.enrich(ev)
    assert not ev.get("denied") and not ev.get("flag")
    assert eb.render(ev).flagged is False


def test_network_and_sockaddr_arguments_are_readable():
    ev = {"ev": "policy", "pid": 7, "comm": "curl", "policy": "net", "function": "tcp_close", "hook": 1, "args": [
        {"i": 0, "t": "sock", "name": "socket", "family": 2, "protocol": 6, "state": 1, "sport": 5555, "dport": 443,
         "saddr": "10.0.0.2", "daddr": "93.184.216.34", "bytes_sent": 120, "bytes_received": 4096}]}
    text = eb.render(ev).text
    assert "tcp 10.0.0.2:5555 -> 93.184.216.34:443 (sent 120 B, received 4096 B)" in text
    ev["args"] = [{"i": 1, "t": "sockaddr", "family": 10, "port": 53, "addr": "::1"}]
    assert "arg1=[::1]:53" in eb.render(ev).text


def test_user_space_actions_are_rate_limited(tmp_path, monkeypatch):
    f = tmp_path / "a.yaml"
    f.write_text("""
apiVersion: cilium.io/v1alpha1
kind: TracingPolicy
metadata: {name: hook}
spec:
  kprobes:
  - call: security_file_permission
    args: [{index: 0, type: file}]
    selectors:
    - matchActions: [{action: GetUrl, argUrl: "http://127.0.0.1:9/x"}]
""")
    c = FakeCollector()
    m = pr.PolicyManager(c, [str(f)])
    m.load_all()
    calls = []
    monkeypatch.setattr(pr.PolicyManager, "_do_action", staticmethod(lambda a: calls.append(a.argument)))
    for _ in range(5):
        m.enrich({"ev": "policy", "pid": 1, "comm": "x", "hook": c.loaded[0][2], "sel": 0, "acted": 0, "args": []})
    m.stop(unload=False)
    assert calls == ["http://127.0.0.1:9/x"] or len(calls) <= 1


def test_the_cgroup_text_yields_container_and_pod():
    cid = "a" * 64
    pod = "12345678-1234-1234-1234-123456789abc"
    k8s = f"0::/kubepods.slice/kubepods-burstable.slice/kubepods-burstable-pod{pod.replace('-', '_')}.slice/cri-containerd-{cid}.scope\n"
    assert parse_cgroup(k8s) == {"container": cid, "pod_uid": pod}
    assert parse_cgroup(f"0::/system.slice/docker-{cid}.scope\n") == {"container": cid}
    assert parse_cgroup("0::/user.slice/session-3.scope\n") == {}


def test_process_context_uses_exec_events_then_proc(tmp_path):
    cache = ProcessCache()
    cache.observe({"ev": "exec", "pid": 900, "ppid": 800, "file": "/usr/bin/curl", "argv": ["curl", "-s", "x"]})
    cache.observe({"ev": "exec", "pid": 800, "ppid": 1, "file": "/usr/bin/bash", "argv": ["bash"]})
    ctx = cache.context(900)
    assert ctx["binary"] == "/usr/bin/curl" and ctx["arguments"] == ["curl", "-s", "x"]
    assert ctx["ancestors"][0] == {"pid": 800, "binary": "/usr/bin/bash"}
    cache.observe({"ev": "exit", "pid": 900})
    assert cache.lookup(900, read_proc=False) == {}
    me = cache.context(os.getpid())  # never seen: read from /proc
    assert me["binary"] and me["arguments"] and me["ancestors"]


def test_process_context_survives_a_missing_process():
    assert ProcessCache().context(2**31 - 5) == {}


def test_policy_check_command_line(tmp_path):
    good = write(tmp_path, "good.yaml", "ok")
    bad = tmp_path / "bad.yaml"
    bad.write_text("apiVersion: cilium.io/v1alpha1\nkind: TracingPolicy\nmetadata: {name: b}\nspec:\n  podSelector: {matchLabels: {a: b}}\n")
    run = lambda *p: subprocess.run([sys.executable, str(ROOT / "main.py"), "--policy-check", *map(str, p)], capture_output=True, text=True)
    r = run(good)
    assert r.returncode == 0 and "ok" in r.stdout
    r = run(good, bad)
    assert r.returncode == 1 and "podSelector is not supported" in r.stderr
    assert run(tmp_path / "missing.yaml").returncode == 1


def test_the_policies_that_ship_compile():
    assert pr.check_files([str(ROOT / "policies")]) == []


def test_policy_flags_need_the_helper():
    with pytest.raises(SystemExit):
        cli.parse_args(["--pid", "1", "--telemetry", "x", "--policy", "p.yaml"])
    with pytest.raises(SystemExit):
        cli.parse_args(["--pid", "1", "--telemetry", "x", "--ebpf", "--policy-reload", "-1", "--policy", "p"])


def test_a_tracked_agent_is_remembered_before_it_can_die(tmp_path):
    c = FakeCollector()
    c.track_listeners = []
    m = pr.PolicyManager(c, [])
    assert m.cache.snapshot in c.track_listeners
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        c.track_listeners[0](child.pid)
    finally:
        child.kill()
        child.wait()
    ctx = m.cache.context(child.pid)  # gone from /proc now, still known
    assert ctx["binary"] and "time.sleep" in " ".join(ctx["arguments"])


def test_a_forked_child_without_an_exec_inherits_its_agents_program():
    cache = ProcessCache()
    cache.observe({"ev": "exec", "pid": 10, "ppid": 1, "file": "/usr/bin/agent", "argv": ["agent"]})
    ctx = cache.context(2**31 - 7, root=10)  # a pid that does not exist
    assert ctx["binary"] == "/usr/bin/agent"
