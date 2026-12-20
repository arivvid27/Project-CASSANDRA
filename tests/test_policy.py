import pytest

from core.policy import PolicyError, ProfileRecorder, to_falco, to_tetragon

yaml = pytest.importorskip("yaml")


def recorded():
    r = ProfileRecorder()
    events = [
        {"ev": "exec", "pid": 10, "comm": "python3", "file": "/usr/bin/git", "argv": ["git", "status"]},
        {"ev": "open", "pid": 10, "comm": "python3", "path": "/work/repo/src/a.py", "flags": 0},
        {"ev": "open", "pid": 10, "path": "/work/repo/out/b.txt", "flags": 0o101},
        {"ev": "open", "pid": 10, "path": "/usr/lib/python3/x.py", "flags": 0},  # plumbing, skipped
        {"ev": "open", "pid": 10, "path": "/home/u/.ssh/id_rsa", "flags": 0},  # sensitive
        {"ev": "connect", "pid": 10, "family": 2, "addr": "203.0.113.9", "port": 443},
        {"ev": "connect", "pid": 10, "family": 2, "addr": "10.0.0.5", "port": 5432},  # internal, skipped
        {"ev": "sni", "pid": 10, "name": "API.example.com"},
        {"ev": "bind", "pid": 10, "family": 2, "addr": "127.0.0.1", "port": 8080},
    ]
    for ev in events:
        r.observe(10, ev)
    return r


def test_profile_collects_what_the_run_did():
    p = recorded().snapshot()
    assert p.execs == {"/usr/bin/git"}
    assert "/work/repo/src/" in p.read_dirs
    assert "/work/repo/out/" in p.write_dirs
    assert not any(d.startswith("/usr/lib") for d in p.read_dirs)
    assert p.peers == {("203.0.113.9", 443)}
    assert p.names == {"api.example.com"}
    assert p.binds == {8080}
    assert "/home/u/.ssh/id_rsa" in p.sensitive
    assert p.comms == {"python3"}


def test_sensitive_directories_are_never_allowed_by_default():
    p = recorded().snapshot()
    text = to_tetragon(p, "demo")
    assert "/home/u/.ssh/" not in text.split("apiVersion")[1]


def test_tetragon_policy_is_valid_yaml_in_audit_mode():
    text = to_tetragon(recorded().snapshot(), "My Agent")
    doc = yaml.safe_load(text)
    assert doc["kind"] == "TracingPolicy" and doc["metadata"]["name"] == "cassandra-my-agent"
    calls = {k["call"]: k for k in doc["spec"]["kprobes"]}
    assert set(calls) == {"security_bprm_check", "security_file_permission", "tcp_connect"}
    exec_sel = calls["security_bprm_check"]["selectors"][0]
    assert exec_sel["matchArgs"][0]["values"] == ["/usr/bin/git"]
    assert exec_sel["matchActions"][0]["action"] == "Post"  # audit by default: nothing is killed
    assert calls["tcp_connect"]["selectors"][0]["matchArgs"][0]["values"] == ["203.0.113.9/32"]
    assert "podSelector" not in doc["spec"]


def test_enforcing_requires_a_scope_and_uses_sigkill():
    p = recorded().snapshot()
    with pytest.raises(PolicyError, match="scope"):
        to_tetragon(p, "a", enforce=True)
    doc = yaml.safe_load(to_tetragon(p, "a", enforce=True, scope={"app": "agent"}))
    assert doc["spec"]["podSelector"]["matchLabels"] == {"app": "agent"}
    for k in doc["spec"]["kprobes"]:  # the default freezes in the kernel and keeps memory for forensics
        assert k["selectors"][0]["matchActions"] == [{"action": "Signal", "argSig": 19}]
    killed = yaml.safe_load(to_tetragon(p, "a", enforce=True, scope={"app": "agent"}, signal="SIGKILL"))
    assert killed["spec"]["kprobes"][0]["selectors"][0]["matchActions"] == [{"action": "Sigkill"}]
    blocked = yaml.safe_load(to_tetragon(p, "a", enforce=True, scope={"app": "agent"}, override=True))
    assert blocked["spec"]["kprobes"][0]["selectors"][0]["matchActions"] == [
        {"action": "Signal", "argSig": 19}, {"action": "Override", "argError": -1}]
    with pytest.raises(PolicyError):
        to_tetragon(p, "a", enforce=True, scope={"a": "b"}, signal="SIGHUP")


def test_no_peers_means_any_external_connection_is_a_deviation():
    r = ProfileRecorder()
    r.observe(1, {"ev": "exec", "pid": 1, "file": "/bin/ls"})
    doc = yaml.safe_load(to_tetragon(r.snapshot()))
    connect = next(k for k in doc["spec"]["kprobes"] if k["call"] == "tcp_connect")
    assert "10.0.0.0/8" in connect["selectors"][0]["matchArgs"][0]["values"]


def test_falco_rules_are_valid_yaml():
    text = to_falco(recorded().snapshot(), "My Agent")
    items = yaml.safe_load(text)
    kinds = [next(iter(i)) for i in items]
    assert kinds.count("rule") == 3 and "list" in kinds
    rules = {i["rule"]: i for i in items if "rule" in i}
    exec_rule = rules["CASSANDRA my_agent unexpected exec"]
    assert "not proc.exepath in (cassandra_my_agent_execs)" in exec_rule["condition"]
    assert "proc.name in (cassandra_my_agent_comms)" in exec_rule["condition"]
    assert "pid=%proc.pid" in exec_rule["output"]  # so CASSANDRA's own Falco source can attribute it


def test_falco_scope_override_and_missing_scope():
    p = recorded().snapshot()
    items = yaml.safe_load(to_falco(p, "a", scope="container.name = agent"))
    assert all("container.name = agent" in i["condition"] for i in items if "rule" in i)
    empty = ProfileRecorder()
    empty.observe(1, {"ev": "exec", "pid": 2, "file": "/bin/ls"})  # pid != root: no comm learned
    with pytest.raises(PolicyError, match="scope"):
        to_falco(empty.snapshot())


def test_only_a_clean_run_can_be_exported():
    r = recorded()
    r.require_clean(0, 0)
    with pytest.raises(PolicyError, match="not a clean run"):
        r.require_clean(1, 0)
    with pytest.raises(PolicyError, match="not a clean run"):
        r.require_clean(0, 1)
    with pytest.raises(PolicyError, match="nothing was observed"):
        ProfileRecorder().require_clean(0, 0)


def test_hostile_strings_cannot_break_out_of_the_yaml():
    r = ProfileRecorder()
    r.observe(1, {"ev": "exec", "pid": 1, "comm": "x", "file": '/bin/a"\n- evil: true\n#'})
    doc = yaml.safe_load(to_tetragon(r.snapshot()))
    values = doc["spec"]["kprobes"][0]["selectors"][0]["matchArgs"][0]["values"]
    assert values == ['/bin/a"\n- evil: true\n#']
