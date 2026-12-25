"""The deployment manifests must keep the least-privilege split; these checks fail if one drifts."""

import configparser
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
DEPLOY = ROOT / "deploy"
CAPS = {"BPF", "PERFMON", "KILL", "SYS_PTRACE"}


def unit():
    cp = configparser.RawConfigParser(strict=False)
    cp.optionxform = str
    cp.read(DEPLOY / "systemd" / "cassandra.service")
    return cp["Service"]


def test_systemd_unit_grants_exactly_the_four_capabilities_and_is_hardened():
    svc = unit()
    for key in ("AmbientCapabilities", "CapabilityBoundingSet"):
        assert {c.removeprefix("CAP_") for c in svc[key].split()} == CAPS, key
    assert svc["NoNewPrivileges"] == "yes" and svc["ProtectSystem"] == "strict"
    assert svc["User"] == "cassandra" and "root" not in svc["User"]
    assert "/var/lib/cassandra/vault" in svc["ReadWritePaths"]
    assert svc["Type"] == "notify" and int(svc["WatchdogSec"]) > 0
    for hardening in ("PrivateTmp", "ProtectKernelModules", "ProtectControlGroups", "RestrictSUIDSGID", "LockPersonality"):
        assert svc[hardening] == "yes", hardening
    # it must still see the whole host, or it cannot find agents
    for forbidden in ("PrivateUsers", "PrivatePIDs", "ProtectProc"):
        assert forbidden not in svc
    assert "--auto-discover" in svc["ExecStart"] and "--ebpf" in svc["ExecStart"]


def test_systemd_unit_pins_the_probes_so_protection_outlives_the_daemon():
    svc = unit()
    assert "--ebpf-persist" in svc["ExecStart"]
    assert "/sys/fs/bpf/cassandra" in svc["ReadWritePaths"]
    assert svc["ExecStartPre"].startswith("+") and "mkdir -p /sys/fs/bpf/cassandra" in svc["ExecStartPre"]


@pytest.mark.skipif(shutil.which("systemd-analyze") is None, reason="systemd-analyze not installed")
def test_systemd_unit_passes_systemd_analyze_verify(tmp_path):
    fake = tmp_path / "opt" / "cassandra"
    fake.mkdir(parents=True)
    exe = fake / "cassandra"
    exe.write_text("#!/bin/sh\n")
    exe.chmod(0o755)
    text = (DEPLOY / "systemd" / "cassandra.service").read_text().replace("/opt/cassandra", str(fake))
    text = "\n".join(l for l in text.splitlines() if not l.startswith(("User=", "Group=")))  # the user need not exist here
    path = tmp_path / "cassandra.service"
    path.write_text(text)
    done = subprocess.run(["systemd-analyze", "verify", str(path)], capture_output=True, text=True)
    problems = [l for l in (done.stdout + done.stderr).splitlines() if l and "cassandra.service" in l and "Failed to" not in l]
    assert not problems, "\n".join(problems)


def test_systemd_env_file_only_uses_variables_the_program_reads():
    import re

    known = "".join((ROOT / f).read_text() for f in ("main.py", "core/config.py", "core/export.py", "core/license.py"))
    for line in (DEPLOY / "systemd" / "cassandra.env").read_text().splitlines():
        m = re.match(r"#?(CASSANDRA_[A-Z_]+)=", line)
        if m:
            assert m.group(1) in known, f"{m.group(1)} is documented in cassandra.env but nothing reads it"


def compose():
    return yaml.safe_load((DEPLOY / "docker" / "docker-compose.yml").read_text())["services"]["cassandra"]


def test_compose_keeps_the_split_and_the_read_only_mounts():
    svc = compose()
    assert svc["pid"] == "host" and svc["cap_drop"] == ["ALL"] and set(svc["cap_add"]) == CAPS
    assert not svc.get("privileged") and svc.get("read_only") is True
    assert "no-new-privileges:true" in svc["security_opt"]
    mounts = {v.split(":")[0]: v for v in svc["volumes"] if v.startswith("/")}
    for path in ("/sys/kernel/btf", "/sys/fs/cgroup", "/sys/kernel/tracing"):
        assert mounts[path].endswith(":ro"), path
    assert "network_mode" not in svc or svc["network_mode"] != "host"


def test_dockerfile_is_multistage_and_runs_the_standalone_build():
    text = (DEPLOY / "docker" / "Dockerfile").read_text()
    assert text.count("\nFROM ") >= 2 and "AS ebpf" in text and "AS app" in text
    assert "--standalone" in text and "--onefile" not in text
    assert "setcap cap_bpf,cap_perfmon+ep" in text and "HEALTHCHECK" in text
    assert "cassandra-ebpf" in text and "cassandra.bpf.o" in text


def daemonset():
    docs = list(yaml.safe_load_all((DEPLOY / "kubernetes" / "daemonset.yaml").read_text()))
    return next(d for d in docs if d["kind"] == "DaemonSet")


def test_daemonset_is_host_pid_unprivileged_with_the_four_capabilities():
    pod = daemonset()["spec"]["template"]["spec"]
    assert pod["hostPID"] is True and not pod.get("hostNetwork")
    (ctr,) = pod["containers"]
    sc = ctr["securityContext"]
    assert sc["privileged"] is False and sc["allowPrivilegeEscalation"] is False and sc["readOnlyRootFilesystem"] is True
    assert sc["capabilities"]["drop"] == ["ALL"] and set(sc["capabilities"]["add"]) == CAPS
    mounts = {m["name"]: m for m in ctr["volumeMounts"]}
    for name in ("btf", "cgroup", "tracefs"):
        assert mounts[name].get("readOnly") is True
    hostpaths = {v["name"]: v["hostPath"]["path"] for v in pod["volumes"] if "hostPath" in v}
    assert hostpaths["data"] == "/var/lib/cassandra"  # the persistent quarantine vault
    keys = {t.get("key") for t in pod["tolerations"]}
    assert {"node-role.kubernetes.io/control-plane", "nvidia.com/gpu"} <= keys
    assert "--auto-discover" in ctr["args"] and "--ebpf" in ctr["args"]
    for probe in ("livenessProbe", "readinessProbe"):
        assert "--healthcheck" in ctr[probe]["exec"]["command"]
    for init in pod.get("initContainers", []):
        assert init["securityContext"]["privileged"] is False


def test_every_manifest_parses_and_the_kustomization_lists_real_files():
    for path in list((DEPLOY / "kubernetes").glob("*.yaml")) + list((DEPLOY / "docker").glob("*.yml")):
        assert list(yaml.safe_load_all(path.read_text())), path
    kust = yaml.safe_load((DEPLOY / "kubernetes" / "kustomization.yaml").read_text())
    for res in kust["resources"]:
        assert (DEPLOY / "kubernetes" / res).is_file(), res
    assert "secret.example.yaml" not in kust["resources"]  # never apply the example secret


def test_all_targets_agree_on_the_image_command_line():
    assert daemonset()["spec"]["template"]["spec"]["containers"][0]["args"] == ["--auto-discover", "--ebpf"]
    assert '"--auto-discover", "--ebpf"' in (DEPLOY / "docker" / "Dockerfile").read_text()


@pytest.mark.parametrize("script", ["scripts/build_release.sh", "deploy/systemd/install.sh", "deploy/systemd/uninstall.sh"])
def test_shell_scripts_parse_and_are_executable(script):
    path = ROOT / script
    assert path.stat().st_mode & 0o111, f"{script} is not executable"
    assert subprocess.run(["bash", "-n", str(path)], capture_output=True).returncode == 0
    if shutil.which("shellcheck"):
        done = subprocess.run(["shellcheck", "-S", "warning", str(path)], capture_output=True, text=True)
        assert done.returncode == 0, done.stdout


def test_build_script_never_uses_onefile_and_keeps_binaries_out_of_git():
    text = (ROOT / "scripts" / "build_release.sh").read_text()
    assert "--standalone" in text and "--onefile" not in text.replace("NOT --onefile", "").replace("not --onefile", "")
    ignore = (ROOT / ".gitignore").read_text().splitlines()
    assert "dist/" in ignore and "build/" in ignore


def test_install_script_sets_file_capabilities_and_a_service_user():
    text = (DEPLOY / "systemd" / "install.sh").read_text()
    assert "setcap cap_bpf,cap_perfmon+ep" in text and "/usr/local/bin/cassandra" in text and "useradd --system" in text
    assert "chmod 0750" in text  # the privileged helper is not world-executable


def test_release_workflow_triggers_on_tags_runs_pytest_and_publishes_checksums():
    wf = yaml.safe_load((ROOT / ".github" / "workflows" / "release.yml").read_text())
    triggers = wf.get("on") or wf[True]
    assert triggers["push"]["tags"] == ["v*"]
    text = (ROOT / ".github" / "workflows" / "release.yml").read_text()
    assert "pytest" in text and "SHA256SUMS.txt" in text and "gh release create" in text
    assert wf["jobs"]["build"]["needs"] == "test"
    assert wf["jobs"]["release"]["needs"] == "build"
