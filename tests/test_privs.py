import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from core import privs

STATUS = """Name:\tx
CapInh:\t0000000000000000
CapPrm:\t000000c000000020
CapEff:\t000000c000000020
CapBnd:\t000001ffffffffff
CapAmb:\t000000c000000020
"""


def test_status_parsing_and_names():
    caps = privs.parse_status(STATUS)
    assert caps["CapEff"] == (1 << 38) | (1 << 39) | (1 << 5)
    assert privs.names(caps["CapEff"]) == ["CAP_KILL", "CAP_PERFMON", "CAP_BPF"]
    assert privs.parse_status("CapEff:\tzz\nnothing") == {}


def test_describe_and_has_effective_on_this_process_never_raise():
    assert set(privs.describe()) == {"effective", "permitted", "ambient"}
    assert privs.has_effective(privs.CAP_BPF, pid=2**30) is False


def test_dropping_with_nothing_held_is_a_noop():
    if os.geteuid() == 0:
        pytest.skip("root holds the caps")
    assert privs.drop_helper_caps() == []


@pytest.mark.skipif(shutil.which("unshare") is None, reason="needs unshare")
def test_drop_removes_bpf_and_perfmon_but_keeps_kill_and_ptrace_in_a_user_namespace():
    """A fresh user namespace gives a process every capability, so the split can be checked unprivileged."""
    code = (
        "import sys, threading; sys.path.insert(0, %r)\n"
        "from core import privs\n"
        "before = privs.describe()['effective']\n"
        "held = privs.drop_helper_caps()\n"
        "after = privs.describe()\n"
        "seen = []\n"
        "t = threading.Thread(target=lambda: seen.append(privs.has_effective(privs.CAP_BPF, 'thread-self'))); t.start(); t.join()\n"
        "print('CAP_BPF' in before, sorted(held), 'CAP_BPF' in after['effective'], 'CAP_PERFMON' in after['permitted'],\n"
        "      'CAP_KILL' in after['effective'], 'CAP_SYS_PTRACE' in after['effective'], seen)\n"
    ) % str(Path(__file__).resolve().parent.parent)
    done = subprocess.run(["unshare", "-Ur", sys.executable, "-c", code], capture_output=True, text=True)
    if done.returncode != 0:
        pytest.skip(f"user namespaces unavailable: {done.stderr.strip()[:80]}")
    assert done.stdout.strip() == "True [38, 39] False False True True [False]"
