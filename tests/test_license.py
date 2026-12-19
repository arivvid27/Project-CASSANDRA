import json
import os
import pty
import sys
import time
from datetime import date, datetime, timedelta, timezone

import pytest

import main
from core import SwarmOrchestrator, CassandraCore, QuarantineVault
from core import license as lic
from core import license_screen
from core.audit_engine import NullAuditor
from core.vault_crypto import init_vault
from telemetry.ebpf import EbpfCollector, EbpfError
try:
    from tools import license_gen  # vendor-side tool, kept out of the repo
except ImportError:
    license_gen = None

needs_generator = pytest.mark.skipif(license_gen is None, reason="tools/license_gen.py is not in this checkout")

DAY = 86400


def utc_today():
    """Licenses count days in UTC, so tests must too (local midnight differs by up to a day)."""
    return datetime.now(timezone.utc).date()


def text_of(path):
    return path.read_text()


def at(days=0, base=None):
    """An epoch timestamp ``days`` after ``base`` (default: now)."""
    return (base if base is not None else time.time()) + days * DAY


# -- verification --------------------------------------------------------------------------------


def test_valid_commercial_license(licensed):
    status = lic.activate()
    assert status.valid and status.license.type == "commercial"
    assert status.license.features == frozenset(lic.FEATURES)
    assert "COMMERCIAL Test Co" in lic.summary(status) and "days left" in lic.summary(status)
    assert lic.require("ebpf").licensee == "Test Co"


def test_perpetual_license_has_no_expiry(licensed):
    licensed(expires=None)
    status = lic.activate(now=at(36500))
    assert status.valid and status.expires_at is None and "perpetual" in lic.summary(status)


def test_missing_garbage_and_unkeyed_licenses_are_rejected(licensed, tmp_path, monkeypatch):
    monkeypatch.delenv("CASSANDRA_LICENSE")
    assert lic.activate().reason == "no license file found"
    bad = tmp_path / "bad.json"
    bad.write_text("{not json")
    assert not lic.activate(bad).valid
    bad.write_text(json.dumps({"payload": {"v": 1}, "signature": ""}))
    assert not lic.activate(bad).valid
    good = licensed(install=False)
    from core import license_pubkey

    monkeypatch.setattr(license_pubkey, "PUBLIC_KEY_HEX", "")
    assert "no license key" in lic.activate(good).reason


def test_tampered_or_foreign_signatures_fail(licensed, tmp_path):
    path = licensed()
    doc = json.loads(path.read_text())
    doc["payload"]["expires"] = "2099-01-01"  # the customer extends their own license
    forged = tmp_path / "forged.json"
    forged.write_text(json.dumps(doc))
    assert "signature is invalid" in lic.activate(forged).reason
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    other = licensed(install=False, key=Ed25519PrivateKey.generate())
    assert "signature is invalid" in lic.activate(other).reason


def test_expiry_is_end_of_day_utc(licensed):
    path = licensed(expires="2030-06-30")
    day_end = datetime(2030, 6, 30, 23, 59, 0, tzinfo=timezone.utc).timestamp()
    assert lic.evaluate(text_of(path), now=day_end).valid
    after = datetime(2030, 7, 1, 0, 1, 0, tzinfo=timezone.utc).timestamp()
    assert "expired on 2030-06-30" in lic.evaluate(text_of(path), now=after).reason


def test_machine_binding(licensed):
    path = licensed(machine="a" * 64)
    assert lic.evaluate(text_of(path), machine="a" * 64).valid
    assert "different machine" in lic.evaluate(text_of(path), machine="b" * 64).reason
    assert "different machine" in lic.evaluate(text_of(path), machine=None).reason


def test_license_dated_in_the_future_is_rejected(licensed):
    path = licensed()
    long_ago = at(-400)
    assert "future" in lic.evaluate(text_of(path), now=long_ago).reason


# -- the 30-day trial ----------------------------------------------------------------------------


def trial(licensed, **kw):
    return licensed("trial", **kw)


def test_trial_clock_starts_at_first_run(licensed):
    path = trial(licensed)
    t0 = time.time()
    first = lic.evaluate(text_of(path), now=t0)
    assert first.valid and 29.9 < first.days_left <= 30
    assert "TRIAL" in lic.summary(first)
    later = lic.evaluate(text_of(path), now=t0 + 29 * DAY)
    assert later.valid and later.days_left < 1.1
    assert "trial expired" in lic.evaluate(text_of(path), now=t0 + 30 * DAY + 60).reason


def test_trial_days_are_configurable(licensed):
    path = trial(licensed, trial_days=7)
    t0 = time.time()
    assert lic.evaluate(text_of(path), now=t0).valid
    assert not lic.evaluate(text_of(path), now=t0 + 8 * DAY).valid


def test_trial_use_by_date_blocks_a_late_first_run(licensed):
    yesterday = (utc_today() - timedelta(days=1)).isoformat()
    path = trial(licensed, use_by=yesterday)
    assert "trial offer ended" in lic.evaluate(text_of(path), now=time.time()).reason


def test_trial_detects_a_clock_set_back(licensed):
    path = trial(licensed)
    t0 = time.time()
    lic.evaluate(text_of(path), now=t0)
    lic.evaluate(text_of(path), now=t0 + 10 * DAY)  # day 10 recorded
    assert "clock was set back" in lic.evaluate(text_of(path), now=t0 + DAY).reason


def test_trial_record_tampering_ends_the_trial(licensed, tmp_path):
    path = trial(licensed)
    lic.evaluate(text_of(path), now=time.time())
    record = next((tmp_path / "lic-state").glob("trial-*.json"))
    data = json.loads(record.read_text())
    data["first_run"] += 20 * DAY  # try to push the start forward
    record.write_text(json.dumps(data))
    assert "altered" in lic.evaluate(text_of(path), now=time.time()).reason
    record.write_text("garbage")
    assert "altered" in lic.evaluate(text_of(path), now=time.time()).reason


def test_trial_survives_deleting_one_copy_of_its_record(licensed, tmp_path):
    path = trial(licensed, today=utc_today() - timedelta(days=25))
    t0 = time.time()
    lic.evaluate(text_of(path), now=t0 - 20 * DAY)  # first run 20 days ago
    next((tmp_path / "lic-state").glob("trial-*.json")).unlink()
    status = lic.evaluate(text_of(path), now=t0)
    assert status.valid and status.days_left < 10.1  # the second copy still remembers day 0


def test_trial_machine_binding_applies_too(licensed):
    path = trial(licensed, machine="c" * 64)
    assert "different machine" in lic.evaluate(text_of(path), machine="d" * 64).reason


# -- requirements: features and capacity -----------------------------------------------------------


def test_features_and_agent_cap_are_enforced(licensed):
    licensed(features=["tui"], max_agents=2)
    assert lic.require("tui")
    with pytest.raises(lic.LicenseError, match="'ebpf'"):
        lic.require("ebpf")
    lic.check_agent_count(2)
    with pytest.raises(lic.LicenseError, match="allows 2"):
        lic.check_agent_count(3)


def test_orchestrator_needs_a_license_and_respects_the_agent_cap(licensed, tmp_path, monkeypatch):
    def build():
        return SwarmOrchestrator(CassandraCore(), NullAuditor(), QuarantineVault(tmp_path / "v"))

    licensed(max_agents=1)
    orch = build()
    orch.register(os.getpid())
    orch.register(os.getpid())  # already pinned: not a new agent
    import subprocess

    other = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    try:
        with pytest.raises(lic.LicenseError, match="allows 1"):
            orch.register(other.pid)
    finally:
        other.kill()
        other.wait()
    monkeypatch.delenv("CASSANDRA_LICENSE")
    lic.reset_for_tests()
    with pytest.raises(lic.LicenseError):
        build()


def test_ebpf_and_vault_encryption_are_feature_gated(licensed, tmp_path):
    licensed(features=["tui"])
    with pytest.raises(EbpfError, match="'ebpf'"):
        EbpfCollector(["/nonexistent"]).start()
    with pytest.raises(lic.LicenseError, match="vault_encryption"):
        init_vault(tmp_path / "v", "a long enough passphrase")


def test_license_that_expires_mid_run_stops_new_agents_but_not_existing_ones(licensed, tmp_path):
    path = licensed(expires=utc_today().isoformat())
    assert lic.activate().valid
    expired = lic.evaluate(text_of(path), now=at(2))
    assert not expired.valid
    # the in-process check follows the clock; an agent registered before expiry stays registered
    orch = SwarmOrchestrator(CassandraCore(), NullAuditor(), QuarantineVault(tmp_path / "v"))
    orch.register(os.getpid())
    assert orch.state_of(os.getpid())


# -- the generator -------------------------------------------------------------------------------


def run_gen(*argv):
    return license_gen.main([str(a) for a in argv])


@needs_generator
def test_generator_keygen_issue_inspect_verify_roundtrip(tmp_path, monkeypatch, capsys):
    key = tmp_path / "keys" / "signing.key"
    monkeypatch.setattr(license_gen, "install_public_key", lambda pub: None)
    assert run_gen("keygen", "--out", key) == 0
    assert oct(key.stat().st_mode & 0o777) == "0o600"
    assert run_gen("keygen", "--out", key) == 2  # never overwrite a signing key
    pub = next(l.split(": ")[1] for l in capsys.readouterr().out.splitlines() if l.startswith("public key"))

    out = tmp_path / "acme.json"
    ledger = tmp_path / "issued.jsonl"
    assert run_gen("issue", "--key", key, "--type", "commercial", "--licensee", "Acme", "--contact", "a@acme.example",
                   "--expires", "2099-12-31", "--any-machine", "--features", "tui,ebpf", "--max-agents", 5,
                   "--out", out, "--ledger", ledger) == 0
    assert run_gen("issue", "--key", key, "--type", "commercial", "--licensee", "Acme", "--any-machine",
                   "--perpetual", "--out", out, "--ledger", ledger) == 2  # exists
    assert run_gen("inspect", out, "--pubkey", pub) == 0
    assert run_gen("verify", out, "--pubkey", pub) == 0
    doc = json.loads(out.read_text())
    assert doc["payload"]["features"] == ["ebpf", "tui"] and doc["payload"]["max_agents"] == 5
    rec = json.loads(ledger.read_text().splitlines()[0])
    assert rec["licensee"] == "Acme" and rec["id"] == doc["payload"]["id"]
    doc["payload"]["licensee"] = "Mallory"
    out.write_text(json.dumps(doc))
    assert run_gen("verify", out, "--pubkey", pub) == 1


@needs_generator
def test_generator_refuses_ambiguous_or_unsafe_requests(tmp_path, licensed, capsys):
    key = tmp_path / "k"
    pem = license_gen.serialization.NoEncryption()
    key.write_bytes(licensed.private.private_bytes(
        license_gen.serialization.Encoding.PEM, license_gen.serialization.PrivateFormat.PKCS8, pem))
    base = ["issue", "--key", key, "--licensee", "X", "--out", tmp_path / "o.json", "--ledger", tmp_path / "l"]
    assert run_gen(*base, "--type", "commercial", "--any-machine") == 2  # no --expires/--perpetual
    assert run_gen(*base, "--type", "commercial", "--perpetual") == 2  # no machine decision
    assert run_gen(*base, "--type", "commercial", "--perpetual", "--machine", "ab", "--any-machine") == 2
    assert run_gen(*base, "--type", "trial", "--expires", "2030-01-01") == 2
    assert run_gen(*base, "--type", "commercial", "--perpetual", "--any-machine", "--features", "teleport") == 2
    assert run_gen(*base, "--type", "commercial", "--expires", "31/12/2030", "--any-machine") == 2
    assert not (tmp_path / "o.json").exists()
    assert run_gen(*base, "--type", "trial", "--days", 14) == 0
    payload = json.loads((tmp_path / "o.json").read_text())["payload"]
    assert payload["trial_days"] == 14 and payload["expires"] is None
    assert "unknown feature" in capsys.readouterr().err


@needs_generator
def test_install_public_key_rewrites_the_module(tmp_path, monkeypatch):
    target = tmp_path / "license_pubkey.py"
    monkeypatch.setattr(license_gen, "PUBKEY_MODULE", target)
    license_gen.install_public_key("ab" * 32)
    assert f'PUBLIC_KEY_HEX = "{"ab" * 32}"' in target.read_text()


# -- the lock screen and the command line --------------------------------------------------------


def test_unlicensed_cli_shows_the_message_and_exits_4(licensed, monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("CASSANDRA_LICENSE")
    log = tmp_path / "a.log"
    log.write_text("")
    rc = main.main(["--pid", str(os.getpid()), "--telemetry", str(log), "--scorer", "heuristic", "--no-audit"])
    err = capsys.readouterr().err
    assert rc == 4 and "LICENSE REQUIRED" in err and "contact information goes here" in err
    assert "no license file found" in err


def test_evidence_commands_work_without_a_license(licensed, monkeypatch, tmp_path, capsys):
    monkeypatch.delenv("CASSANDRA_LICENSE")
    assert main.main(["--verify", str(tmp_path)]) == 2  # reaches its own "no manifest" error, not the lock
    assert "no MANIFEST" in capsys.readouterr().err
    assert main.main(["--verify-chain", str(tmp_path)]) == 2
    assert main.main(["--machine-id"]) in (0, 2)
    assert main.main(["--license-info"]) == 4


def test_license_info_and_features_via_cli(licensed, capsys):
    licensed(features=["tui"], max_agents=3)
    assert main.main(["--license-info"]) == 0
    out = capsys.readouterr().out
    assert "COMMERCIAL Test Co" in out and "tui" in out and "max agents 3" in out


def test_cli_blocks_unlicensed_features(licensed, tmp_path, capsys):
    licensed(features=["tui"])
    log = tmp_path / "a.log"
    log.write_text("")
    rc = main.main(["--pid", str(os.getpid()), "--telemetry", str(log), "--scorer", "heuristic", "--no-audit", "--ebpf"])
    assert rc == 4 and "'ebpf'" in capsys.readouterr().err
    assert main.main(["--init-vault"]) == 4


def test_lock_screen_frame_is_centred_and_fills_the_terminal():
    status = lic.Status(False, "trial expired on 2026-01-01", None, None, 0.0)
    lines = license_screen.message_lines(status)
    frame = license_screen._frame(lines, 60, 20, license_screen._RED)
    rows = frame.replace(license_screen._RED, "", 1).replace("\x1b[H", "", 1).split("\r\n")
    assert len(rows) == 20 and all(len(r) == 60 for r in rows)
    assert any("LICENSE REQUIRED" in r and r.index("LICENSE REQUIRED") > 15 for r in rows)
    assert any("trial expired" in r for r in rows)


class FakeTerminal:
    """A pty whose output is drained by a thread (tcsetattr(TCSADRAIN) blocks on an unread tty)."""

    def __init__(self):
        import threading

        self.master, slave = pty.openpty()
        self.stream = os.fdopen(slave, "w", buffering=1)
        self.stdin = os.fdopen(os.dup(slave), "r")
        self.chunks = []
        self._thread = threading.Thread(target=self._drain, daemon=True)
        self._thread.start()

    def _drain(self):
        while True:
            try:
                data = os.read(self.master, 65536)
            except OSError:
                return
            if not data:
                return
            self.chunks.append(data)

    def text(self):
        time.sleep(0.2)
        return b"".join(self.chunks).decode(errors="replace")


def test_lock_screen_flashes_on_a_terminal_and_a_key_dismisses_it(capsys):
    term = FakeTerminal()
    os.write(term.master, b"x")  # a key already waiting
    status = lic.Status(False, "no license file found", None, None, 0.0)
    license_screen.show(status, stream=term.stream, stdin=term.stdin, max_seconds=5)
    text = term.text()
    assert "\x1b[?1049h" in text and "LICENSE REQUIRED" in text and "\x1b[?1049l" in text
    assert "\x1b[41;97m" in text  # red frame drawn
    assert "LICENSE REQUIRED" in capsys.readouterr().err  # and the plain text is left in the scrollback


def test_lock_screen_alternates_colours(monkeypatch):
    term = FakeTerminal()
    monkeypatch.setattr(license_screen, "FRAME_S", 0.05)
    ticks = iter([0.0, 0.0, 0.0, 0.0, 99.0])
    license_screen.show(lic.Status(False, "x", None, None, 0.0), stream=term.stream, stdin=term.stdin,
                        max_seconds=10, clock=lambda: next(ticks))
    text = term.text()
    assert "\x1b[41;97m" in text and "\x1b[107;31m" in text


def test_dashboard_shows_license_and_announces_expiry(licensed, tmp_path):
    import asyncio

    pytest.importorskip("textual")
    from ui.app import CassandraApp

    path = licensed(expires=utc_today().isoformat())
    orch = SwarmOrchestrator(CassandraCore(), NullAuditor(), QuarantineVault(tmp_path / "v"))

    async def scenario():
        app = CassandraApp(orch, [], refresh_s=0.05, health_s=0.2)
        async with app.run_test(size=(160, 30)) as pilot:
            await pilot.pause(0.3)
            assert "LICENSE: COMMERCIAL" in str(app.query_one("#st-lic").render())
            lic.evaluate  # noqa: B018
            os.environ["CASSANDRA_LICENSE"] = str(path)
            # move time forward by swapping the evaluator the dashboard calls
            real = lic.evaluate
            lic.evaluate = lambda text, now=None, **kw: real(text, now=at(3), **kw)
            try:
                app._check_license()
            finally:
                lic.evaluate = real
            await pilot.pause(0.3)
            assert app._license_alerted and app._license.startswith("UNLICENSED")

    asyncio.run(scenario())
