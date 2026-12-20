"""Stress and adversarial tests for the license engine.

Scenario matrix (success, failure, expired, tampered, missing, free), fuzzing, concurrency and a
real-CLI pass in a sandbox copy. Everything is offline. The sandbox pass needs the vendor generator
(tools/license_gen.py, git-ignored) and skips without it.
"""

import base64
import json
import multiprocessing
import os
import random
import shutil
import subprocess
import sys
import time
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest

from core import license as lic
from core import license_pubkey

DAY = 86400
ROOT = Path(__file__).resolve().parent.parent


def doc_of(path):
    return json.loads(Path(path).read_text())


def check(path, now=None, machine="m1", **kw):
    return lic.evaluate(Path(path).read_text(), now=now, machine=machine, **kw)


def at_utc(y, m, d, h=0, mi=0, s=0):
    return datetime(y, m, d, h, mi, s, tzinfo=timezone.utc).timestamp()


# -- the scenario matrix -------------------------------------------------------------------------


def test_matrix_success(licensed):
    for name, kw, now in [
        ("commercial dated", dict(), None),
        ("commercial perpetual", dict(expires=None), None),
        ("commercial 100y out", dict(expires="2126-01-01"), None),
        ("machine bound, right machine", dict(machine="m1"), None),
        ("feature subset", dict(features=["tui"]), None),
        ("agent cap", dict(max_agents=3), None),
    ]:
        path = licensed(install=False, **kw)
        st = check(path, now)
        assert st.valid, f"{name}: {st.reason}"


def test_matrix_free_institutional_license(licensed):
    """'Free' is an ordinary license: perpetual, any machine, all features, no agent cap."""
    path = licensed(install=False, expires=None, machine=None, licensee="State University (free, institutional)",
                    contact="research@uni.example")
    for now in (time.time(), time.time() + 50 * 365 * DAY):
        st = check(path, now, machine="a-completely-different-host")
        assert st.valid and st.expires_at is None and st.license.max_agents is None
        assert st.license.features == frozenset(lic.FEATURES)
    assert "perpetual" in lic.summary(check(path))


@pytest.mark.parametrize("delta_days,valid", [(-2, False), (-1, False), (0, True), (30, True)])
def test_matrix_commercial_expiry_boundary(licensed, delta_days, valid):
    expires = (datetime.now(timezone.utc).date() + timedelta(days=delta_days)).isoformat()  # licenses count in UTC
    st = check(licensed(install=False, expires=expires))
    assert st.valid is valid, st.reason
    if not valid:
        assert "expired" in st.reason


def test_expiry_exact_second_boundary(licensed):
    path = licensed(install=False, expires="2030-06-15", today=date(2030, 1, 1))
    assert check(path, at_utc(2030, 6, 15, 23, 59, 59)).valid
    assert not check(path, at_utc(2030, 6, 15, 23, 59, 59) + 1.5).valid
    assert not check(path, at_utc(2030, 6, 16)).valid


@pytest.mark.parametrize("day,valid", [(0, True), (1, True), (29, True), (29.99, True), (30.01, False), (31, False), (400, False)])
def test_matrix_trial_30_days(licensed, day, valid):
    path = licensed("trial", install=False)
    t0 = time.time()
    assert check(path, t0).valid  # first run starts the clock
    st = check(path, t0 + day * DAY)
    assert st.valid is valid, st.reason
    if not valid:
        assert "expired" in st.reason


def test_trial_survives_many_restarts_and_never_extends(licensed):
    path = licensed("trial", install=False, trial_days=10)
    t0 = time.time()
    results = [check(path, t0 + h * 3600).valid for h in range(0, 24 * 12, 5)]
    assert results[:48] == [True] * 48  # first 10 days
    assert results[-1] is False
    assert results == sorted(results, reverse=True)  # once expired it never comes back


@pytest.mark.parametrize("which", ["wrong-machine", "future-issue", "wrong-product", "wrong-version", "bad-type"])
def test_matrix_failures(licensed, which):
    key = licensed.private
    path = licensed(install=False, **({"machine": "other"} if which == "wrong-machine" else {}),
                    **({"today": datetime.now(timezone.utc).date() + timedelta(days=30)} if which == "future-issue" else {}))
    doc = doc_of(path)
    if which in ("wrong-product", "wrong-version", "bad-type"):
        field, value = {"wrong-product": ("product", "other"), "wrong-version": ("v", 99), "bad-type": ("type", "lifetime")}[which]
        doc["payload"][field] = value
        doc["signature"] = base64.b64encode(key.sign(lic.canonical(doc["payload"]))).decode()  # validly signed nonsense
        path.write_text(json.dumps(doc))
    st = check(path)
    assert not st.valid and st.reason


# -- tampering -----------------------------------------------------------------------------------


def test_every_payload_field_is_covered_by_the_signature(licensed):
    path = licensed(machine="m1", max_agents=2, features=["tui"])
    original = doc_of(path)
    changes = {"licensee": "Mallory", "contact": "x", "expires": "2999-01-01", "machine": None, "max_agents": 99,
               "features": ["tui", "ebpf", "vault_encryption"], "id": "another-id", "issued": "2000-01-01",
               "type": "trial", "v": 2, "product": "x"}
    for field, value in changes.items():
        doc = json.loads(json.dumps(original))
        doc["payload"][field] = value
        assert not check_doc(doc).valid, f"editing {field!r} was accepted"
    doc = json.loads(json.dumps(original))
    doc["payload"]["extra"] = "smuggled"
    assert not check_doc(doc).valid
    del doc["payload"]["extra"], doc["payload"]["machine"]
    assert not check_doc(doc).valid  # removing a field


def check_doc(doc, **kw):
    return lic.evaluate(json.dumps(doc), machine="m1", **kw)


def test_every_signature_bit_and_truncation_is_rejected(licensed):
    doc = doc_of(licensed(machine="m1"))
    sig = bytearray(base64.b64decode(doc["signature"]))
    for i in range(len(sig)):
        for bit in (0, 7):
            flipped = bytearray(sig)
            flipped[i] ^= 1 << bit
            assert not check_doc({**doc, "signature": base64.b64encode(bytes(flipped)).decode()}).valid
    for n in range(len(sig)):
        assert not check_doc({**doc, "signature": base64.b64encode(bytes(sig[:n])).decode()}).valid
    for junk in ("", "!!!", "AAAA", None, 5, [], {}):
        assert not check_doc({**doc, "signature": junk}).valid


def test_license_signed_by_another_key_is_rejected_even_if_perfect(licensed):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    import conftest

    attacker = Ed25519PrivateKey.generate()
    forged = conftest._signed(attacker, "commercial", "Mallory", "m@x", expires=None, machine=None)
    assert not check_doc(forged).valid
    assert "signature" in check_doc(forged).reason


def test_file_level_fuzz_never_raises_and_never_validates(licensed):
    text = licensed(machine="m1").read_text()
    rng = random.Random(1234)
    for n in range(len(text)):  # every truncation
        assert not lic.evaluate(text[:n], machine="m1").valid
    for _ in range(1500):  # random single-byte corruptions and random junk
        i = rng.randrange(len(text))
        mutated = text[:i] + chr(rng.choice(range(32, 127))) + text[i + 1:]
        if mutated != text:
            st = lic.evaluate(mutated, machine="m1")
            if st.valid:  # only an edit that changes nothing that is signed may pass (e.g. spare base64 bits)
                a, b = json.loads(mutated), json.loads(text)
                assert a["payload"] == b["payload"]
                assert base64.b64decode(a["signature"]) == base64.b64decode(b["signature"])
        blob = bytes(rng.randrange(256) for _ in range(rng.randrange(0, 400)))
        assert not lic.evaluate(blob.decode("latin-1"), machine="m1").valid
    for hostile in ("null", "[]", "0", '"x"', "{}", '{"payload":null}', '{"payload":[],"signature":1}',
                    '{"payload":{"v":1,"product":"cassandra","type":"trial","trial_days":"30","id":"a","issued":"2020-01-01"},"signature":"AA=="}',
                    "{" * 5000, "[" * 5000, '{"payload":{"v":1}}\x00', "﻿" + text):
        assert not lic.evaluate(hostile, machine="m1").valid


def test_missing_unreadable_empty_and_huge_files(licensed, tmp_path, monkeypatch):
    monkeypatch.delenv("CASSANDRA_LICENSE")
    assert lic.activate(tmp_path / "nope.json").reason == "no license file found"
    empty = tmp_path / "empty.json"
    empty.write_text("")
    assert not lic.activate(empty).valid
    adir = tmp_path / "adir.json"
    adir.mkdir()
    assert not lic.activate(adir).valid  # a directory is not a license
    (tmp_path / "binary.json").write_bytes(os.urandom(4096))
    assert not lic.activate(tmp_path / "binary.json").valid
    huge = tmp_path / "huge.json"
    huge.write_text("x" * (8 * 1024 * 1024))
    started = time.time()
    assert not lic.activate(huge).valid
    assert time.time() - started < 5
    if os.geteuid() != 0:
        locked = tmp_path / "locked.json"
        locked.write_text("{}")
        locked.chmod(0)
        assert not lic.activate(locked).valid
    link = tmp_path / "link.json"
    link.symlink_to(tmp_path / "nowhere.json")
    assert lic.activate(link).reason == "no license file found"


def test_path_precedence_flag_env_default(licensed, tmp_path, monkeypatch):
    good = licensed(install=False, licensee="From Flag")
    env_one = licensed(install=False, licensee="From Env")
    monkeypatch.setenv("CASSANDRA_LICENSE", str(env_one))
    assert lic.activate(good).license.licensee == "From Flag"
    assert lic.activate().license.licensee == "From Env"
    monkeypatch.setenv("CASSANDRA_LICENSE", str(tmp_path / "missing.json"))
    assert lic.activate().reason == "no license file found"  # env points nowhere: no silent fallback to a stale file


# -- trial record abuse --------------------------------------------------------------------------


def records(tmp_path):
    base = tmp_path / "lic-state"
    return sorted(p for p in base.rglob("*") if p.is_file())


def test_trial_record_attacks(licensed, tmp_path):
    path = licensed("trial", install=False)
    t0 = time.time()
    assert check(path, t0).valid
    first, second = records(tmp_path)
    for attack in ("garbage", "empty", "stale-copy", "forged-start", "binary"):
        for rec in (first, second):
            saved = rec.read_text()
            if attack == "garbage":
                rec.write_text("{{{")
            elif attack == "empty":
                rec.write_text("")
            elif attack == "binary":
                rec.write_bytes(os.urandom(64))
            elif attack == "forged-start":
                data = json.loads(saved)
                data["first_run"] = time.time() + 20 * DAY  # try to push the start into the future
                rec.write_text(json.dumps(data))
            st = check(path, t0 + 1)
            if attack == "stale-copy":
                assert st.valid
            else:
                assert not st.valid and "altered" in st.reason, (attack, rec.name, st.reason)
            rec.write_text(saved)
            assert check(path, t0 + 2).valid  # restored records recover


def test_trial_deleting_both_records_restarts_the_clock_but_one_does_not(licensed, tmp_path):
    path = licensed("trial", install=False)
    t0 = time.time()
    check(path, t0)
    a, b = records(tmp_path)
    a.unlink()
    assert not check(path, t0 + 31 * DAY).valid  # one record is enough to remember
    check(path, t0)  # rewrites a
    for p in records(tmp_path):
        p.unlink()
    assert check(path, t0 + 31 * DAY).valid  # documented limit: wiping both state files restarts the trial


def test_trial_clock_skew_boundaries(licensed):
    path = licensed("trial", install=False)
    t0 = time.time()
    check(path, t0 + 3600)  # last seen = t0+1h
    assert check(path, t0 + 3600 - lic.CLOCK_SKEW_S + 1).valid  # within tolerance
    st = check(path, t0 + 3600 - lic.CLOCK_SKEW_S - 5)
    assert not st.valid and "clock" in st.reason
    assert check(path, t0 + 7200).valid  # and recovers when the clock is right again


def test_unwritable_state_does_not_break_a_valid_trial(licensed, tmp_path, monkeypatch):
    blocker = tmp_path / "blocked"
    blocker.write_text("a file, not a directory")
    monkeypatch.setenv("CASSANDRA_STATE_DIR", str(blocker))
    assert check(licensed("trial", install=False)).valid


def _hammer(args):
    path, state, n = args
    os.environ["CASSANDRA_STATE_DIR"] = state
    from core import license as l
    from core import license_pubkey as lp
    lp.PUBLIC_KEY_HEX = os.environ["CWL_PUB"]
    bad = []
    for _ in range(n):
        st = l.evaluate(Path(path).read_text(), machine="m1", now=time.time() + random.random())
        if not st.valid:
            bad.append(st.reason)
    return bad


def test_many_processes_starting_a_trial_at_once_never_corrupt_each_other(licensed, tmp_path, monkeypatch):
    """Eight processes hammer the same trial; none may see a false 'record was altered'."""
    path = licensed("trial", install=False)
    monkeypatch.setenv("CWL_PUB", license_pubkey.PUBLIC_KEY_HEX)
    ctx = multiprocessing.get_context("fork")
    flat = []
    with ctx.Pool(8) as pool:
        for round_ in range(25):  # each round is a fresh first run, which is where the race lives
            state = tmp_path / f"hammer-state-{round_}"
            flat += [r for f in pool.map(_hammer, [(str(path), str(state), 40)] * 8) for r in f]
    assert not flat, f"{len(flat)} false failures, e.g. {flat[0]}"


def test_throughput(licensed):
    text = licensed(machine="m1").read_text()
    started = time.perf_counter()
    for _ in range(2000):
        assert lic.evaluate(text, machine="m1").valid
    assert time.perf_counter() - started < 10


def test_threads_share_the_active_license_safely(licensed):
    import threading

    errors = []

    def work():
        for _ in range(300):
            try:
                lic.require("ebpf")
                lic.current()
            except Exception as exc:  # noqa: BLE001
                errors.append(exc)

    threads = [threading.Thread(target=work) for _ in range(8)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert not errors


# -- the real CLI in a sandbox copy of the repo --------------------------------------------------

GEN = ROOT / "tools" / "license_gen.py"
needs_generator = pytest.mark.skipif(not GEN.exists(), reason="tools/license_gen.py is not in this checkout")


@pytest.fixture(scope="module")
def sandbox(tmp_path_factory):
    """A copy of the code with its own freshly generated key, so the real repo is never touched."""
    root = tmp_path_factory.mktemp("sandbox")
    code = root / "code"
    shutil.copytree(ROOT, code, ignore=shutil.ignore_patterns(
        ".venv", "venv", ".git", "__pycache__", "quarantine_vault", "build", "*.egg-info", ".pytest_cache", "tests", "*.log"))
    env = {**os.environ, "CASSANDRA_REPO": str(code), "HOME": str(root / "home"), "XDG_STATE_HOME": str(root / "home" / ".state"),
           "PYTHONDONTWRITEBYTECODE": "1"}
    env.pop("CASSANDRA_LICENSE", None)
    (root / "home").mkdir()
    keys = root / "keys"
    keys.mkdir()
    out = subprocess.run([sys.executable, str(GEN), "keygen", "--out", str(keys / "signing.key"), "--install"],
                         env=env, capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    return {"code": code, "env": env, "keys": keys, "root": root, "home": root / "home"}


def gen(sb, *argv):
    return subprocess.run([sys.executable, str(GEN), *map(str, argv)], env=sb["env"], capture_output=True, text=True)


def issue(sb, name, *argv):
    out = sb["root"] / f"{name}.json"
    done = gen(sb, "issue", "--key", sb["keys"] / "signing.key", "--ledger", sb["root"] / "ledger.jsonl", "--out", out,
               "--licensee", name, "--contact", f"{name}@example.com", *argv)
    assert done.returncode == 0, done.stderr
    return out


def cassandra(sb, *argv, license=None, extra_env=None):
    env = {**sb["env"], "CASSANDRA_REQUIRE_LICENSE": "1", **(extra_env or {})}  # these tests are about the strict gate
    if license:
        env["CASSANDRA_LICENSE"] = str(license)
    return subprocess.run([sys.executable, str(sb["code"] / "main.py"), *map(str, argv)], env=env, cwd=sb["code"],
                          capture_output=True, text=True, timeout=60, stdin=subprocess.DEVNULL)


def guard_args(sb, *more):
    log = sb["root"] / "agent.log"
    log.write_text("")
    return ["--pid", os.getpid(), "--telemetry", log, "--scorer", "heuristic", "--no-audit", *more]


@needs_generator
def test_cli_matrix_end_to_end(sandbox):
    sb = sandbox
    ok = issue(sb, "ok", "--type", "commercial", "--expires", "2099-12-31", "--any-machine")
    free = issue(sb, "uni-free", "--type", "commercial", "--perpetual", "--any-machine")
    tui_only = issue(sb, "tui-only", "--type", "commercial", "--perpetual", "--any-machine", "--features", "tui")
    other_host = issue(sb, "other-host", "--type", "commercial", "--perpetual", "--machine", "0" * 64)
    expired = issue(sb, "expired", "--type", "commercial", "--expires", "2099-12-31", "--any-machine")
    d = json.loads(expired.read_text())
    d["payload"]["expires"] = "2020-01-01"  # edited after signing
    tampered = sb["root"] / "tampered.json"
    tampered.write_text(json.dumps(d))
    garbage = sb["root"] / "garbage.json"
    garbage.write_text("this is not a license")
    old = issue(sb, "old", "--type", "commercial", "--expires", "2021-01-01", "--any-machine")  # the generator allows back-dating

    cases = [  # name, license, argv, exit code, text expected in stdout+stderr
        ("valid, info", ok, ["--license-info"], 0, "COMMERCIAL ok"),
        ("free institutional, info", free, ["--license-info"], 0, "perpetual"),
        ("expired, info", old, ["--license-info"], 4, "expired on 2021-01-01"),
        ("tampered, info", tampered, ["--license-info"], 4, "signature is invalid"),
        ("garbage, info", garbage, ["--license-info"], 4, "not valid"),
        ("missing, info", sb["root"] / "missing.json", ["--license-info"], 4, "no license file found"),
        ("other machine, info", other_host, ["--license-info"], 4, "different machine"),
        ("expired, guard", old, guard_args(sb), 4, "LICENSE REQUIRED"),
        ("tampered, guard", tampered, guard_args(sb), 4, "LICENSE REQUIRED"),
        ("missing, guard", None, guard_args(sb), 4, "contact information goes here"),
        ("tui feature missing", tui_only, guard_args(sb, "--ebpf"), 4, "'ebpf'"),
        ("vault feature missing", tui_only, ["--init-vault"], 4, "vault_encryption"),
        ("evidence is free, verify", None, ["--verify", sb["root"]], 2, "no MANIFEST"),
        ("evidence is free, chain", garbage, ["--verify-chain", sb["root"]], 2, ""),
        ("machine-id is free", None, ["--machine-id"], 0, ""),
    ]
    failures = []
    for name, license_file, argv, code, text in cases:
        r = cassandra(sb, *argv, license=license_file)
        if r.returncode != code or text not in r.stdout + r.stderr:
            failures.append(f"{name}: exit {r.returncode} (want {code}), want {text!r} in:\n{r.stdout}{r.stderr}")
    assert not failures, "\n\n".join(failures)


@needs_generator
def test_cli_valid_license_gets_past_the_gate(sandbox):
    sb = sandbox
    ok = issue(sb, "gate", "--type", "commercial", "--expires", "2099-12-31", "--any-machine")
    r = cassandra(sb, "--pid", 999999, "--telemetry", sb["root"] / "x.log", "--scorer", "heuristic", "--no-audit", license=ok)
    assert "LICENSE REQUIRED" not in r.stdout + r.stderr and r.returncode != 4


@needs_generator
def test_cli_trial_lifecycle_and_sandbox_isolated_state(sandbox):
    sb = sandbox
    trial = issue(sb, "trial", "--type", "trial", "--days", "30")
    first = cassandra(sb, "--license-info", license=trial)
    assert first.returncode == 0 and "TRIAL" in first.stdout and "30 days left" in first.stdout or "29 days left" in first.stdout
    state = list((sb["home"]).rglob("trial-*.json")) + list((sb["home"]).rglob(".t-*"))
    assert len(state) == 2, state
    for f in state:  # corrupt the records: the trial is used up
        f.write_text("tampered")
    again = cassandra(sb, "--license-info", license=trial)
    assert again.returncode == 4 and "altered" in again.stdout


@needs_generator
def test_generator_rejects_unsafe_requests_and_keeps_a_ledger(sandbox):
    sb = sandbox
    key = sb["keys"] / "signing.key"
    base = ["issue", "--key", key, "--ledger", sb["root"] / "ledger2.jsonl", "--licensee", "X", "--out", sb["root"] / "bad.json"]
    for argv in (["--type", "commercial", "--any-machine"],  # no expiry and not perpetual
                 ["--type", "commercial", "--perpetual"],  # no machine decision
                 ["--type", "commercial", "--perpetual", "--any-machine", "--features", "teleport"],
                 ["--type", "trial", "--days", "0"],
                 ["--type", "commercial", "--perpetual", "--any-machine", "--max-agents", "0"]):
        done = gen(sb, *base, *argv)
        assert done.returncode != 0, argv
        assert not (sb["root"] / "bad.json").exists()
    assert not (sb["root"] / "ledger2.jsonl").exists() or not (sb["root"] / "ledger2.jsonl").read_text().strip()
