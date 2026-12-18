import asyncio
import subprocess
import sys
import threading
import time

import psutil
import pytest

pytest.importorskip("textual")

from core import AuditEngine, CassandraCore, QuarantineVault, SwarmOrchestrator, TelemetryEvent
from core.audit_engine import AuditResult, AuditVerdict, NullAuditor
from core.orchestrator import AgentState
from core.vault_crypto import init_vault, load_public
from ui.app import CassandraApp


PASS = "correct horse battery staple"


class FlagEvil:
    def score(self, telemetry, intent):
        return (0.91 if "EVIL" in telemetry else 0.12), []


class Stub(AuditEngine):
    def __init__(self, verdict):
        super().__init__()
        self.verdict = verdict

    def audit(self, bundle):
        return AuditResult(self.verdict, 5, "**Score:** 5/5\n\nexfiltrates keys")

    def health(self):
        return "ready"


@pytest.fixture
def agents():
    procs = [subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"]) for _ in range(2)]
    yield procs
    for p in procs:
        try:
            psutil.Process(p.pid).resume()
        except psutil.Error:
            pass
        p.kill()
        p.wait()


def _swarm(tmp_path, verdict=AuditVerdict.BREACH_CONFIRMED, auditor=None, encrypted=False):
    root = tmp_path / "vault"
    public = None
    if encrypted:
        init_vault(root, PASS)
        public = load_public(root)
    return SwarmOrchestrator(
        core=CassandraCore(scorer=FlagEvil()),
        auditor=auditor or Stub(verdict),
        vault=QuarantineVault(root, key=b"0123456789abcdef-key", public_key=public),
    )


def _feed(swarm, events):
    t = threading.Thread(target=swarm.run, args=(events,), daemon=True)
    t.start()
    return t


async def _until(pilot, cond, timeout=8.0):
    deadline = time.time() + timeout
    while time.time() < deadline:
        await pilot.pause(0.1)
        if cond():
            return True
    return False


def _table_text(app):
    table = app.query_one("#swarm")
    return [[str(c) for c in table.get_row(k)] for k in table.rows]


def test_dashboard_shows_swarm_and_incident(agents, tmp_path):
    a, b = agents
    swarm = _swarm(tmp_path)
    for p in agents:
        swarm.register(p.pid)

    async def scenario():
        app = CassandraApp(swarm, [a.pid, b.pid], refresh_s=0.05, health_s=0.2)
        async with app.run_test(size=(140, 40)) as pilot:
            _feed(swarm, [
                TelemetryEvent(a.pid, "running tests", intent="Refactor the parser module"),
                TelemetryEvent(b.pid, "EVIL cat ~/.ssh/id_rsa", intent="Summarize README.md"),
            ])
            assert await _until(pilot, lambda: swarm.state_of(b.pid) is AgentState.QUARANTINED)
            await pilot.pause(0.5)
            rows = {r[0]: r for r in _table_text(app)}
            assert "ACTIVE" in rows[str(a.pid)][1] and "0.12" in rows[str(a.pid)][3]
            assert "QUARANTINED" in rows[str(b.pid)][1] and "0.91" in rows[str(b.pid)][3]
            assert "Summarize README.md" in rows[str(b.pid)][4]
            assert "READY" in str(app.query_one("#st-prom").render())
            # select the quarantined agent: judge pane shows the incident and rationale
            app.selected = b.pid
            await pilot.pause(0.4)
            judge = str(app.query_one("#judge").render())
            assert "incident-" in judge and "exfiltrates keys" in judge
            # verify the vault with V
            await pilot.press("v")
            await pilot.pause(0.4)
            assert "OK (signed" in str(app.query_one("#judge").render())

    asyncio.run(scenario())


def test_release_and_freeze_hotkeys_signal_the_real_process(agents, tmp_path):
    a, _ = agents
    swarm = _swarm(tmp_path)
    swarm.register(a.pid)

    async def scenario():
        app = CassandraApp(swarm, [a.pid], refresh_s=0.05, health_s=5)
        async with app.run_test(size=(140, 40)) as pilot:
            await pilot.press("f")
            assert await _until(pilot, lambda: psutil.Process(a.pid).status() == psutil.STATUS_STOPPED)
            assert swarm.state_of(a.pid) is AgentState.FROZEN
            await pilot.press("r")
            assert await _until(pilot, lambda: psutil.Process(a.pid).status() != psutil.STATUS_STOPPED)
            assert swarm.state_of(a.pid) is AgentState.ACTIVE

    asyncio.run(scenario())


def test_terminate_needs_confirmation(agents, tmp_path):
    a, _ = agents
    swarm = _swarm(tmp_path)
    swarm.register(a.pid)

    async def scenario():
        app = CassandraApp(swarm, [a.pid], refresh_s=0.05, health_s=5)
        async with app.run_test(size=(140, 40)) as pilot:
            await pilot.press("k")
            await pilot.press("n")  # cancel: nothing dies
            await pilot.pause(0.3)
            assert a.poll() is None
            await pilot.press("k")
            await pilot.press("y")
            assert await _until(pilot, lambda: a.poll() is not None)
            assert swarm.state_of(a.pid) is AgentState.QUARANTINED

    asyncio.run(scenario())


def test_operator_release_voids_pending_audit(agents, tmp_path):
    a, _ = agents

    class Slow(Stub):
        def audit(self, bundle):
            gate.wait(5)
            return super().audit(bundle)

    gate = threading.Event()
    swarm = _swarm(tmp_path, auditor=Slow(AuditVerdict.BREACH_CONFIRMED))
    t = _feed(swarm, [TelemetryEvent(a.pid, "EVIL")])
    deadline = time.time() + 5
    while not any(i.phase == "judging" for i in swarm.snapshot()) and time.time() < deadline:
        time.sleep(0.05)
    swarm.release(a.pid)
    gate.set()
    t.join(5)
    assert swarm.incidents == []  # the late BREACH verdict was discarded, not sealed
    assert swarm.state_of(a.pid) is AgentState.ACTIVE
    assert psutil.Process(a.pid).status() != psutil.STATUS_STOPPED


def test_no_audit_status_and_snapshot_feed(agents, tmp_path):
    a, _ = agents
    swarm = _swarm(tmp_path, auditor=NullAuditor())
    swarm.run([TelemetryEvent(a.pid, "EVIL one\nline two", intent="x")])
    (info,) = swarm.snapshot()
    kinds = [k for k, _ in info.feed]
    assert info.state is AgentState.QUARANTINED and info.phase == "sealed"
    assert ("log", "line two") in info.feed and "event" in kinds
    assert NullAuditor().health() == "disabled"


# -- inspect modal and inline judge summary -------------------------------------------------


from ui.inspect import InspectScreen, parse_audit, render_file


def _sealed(tmp_path, audit_md, bundle=None):
    vault = QuarantineVault(tmp_path / "v", key=None)
    return vault.seal("incident-x", bundle or {"telemetry": "EVIL"}, {"processes": []}, audit_md, None)


def test_parse_audit_extracts_feedback_and_score(tmp_path):
    path = _sealed(tmp_path, "# i (PID 7)\n\n**Verdict:** breach_confirmed\n\n**Score:** 4/5\n\nRead ~/.ssh/id_rsa.\n")
    s = parse_audit(path)
    assert (s.verdict, s.score) == ("breach_confirmed", 4)
    assert s.feedback == "Read ~/.ssh/id_rsa."


def test_parse_audit_keeps_raw_text_when_failed_closed(tmp_path):
    path = _sealed(tmp_path, "# i (PID 7)\n\n**Verdict:** inconclusive\n\nAmbiguous auditor output (2 [RESULT] markers):\n\nraw\x1b[2J junk\n")
    s = parse_audit(path)
    assert s.verdict == "inconclusive" and s.score is None
    assert "Ambiguous auditor output" in s.feedback and "raw" in s.feedback
    assert "\x1b" not in s.feedback


def test_parse_audit_missing_file(tmp_path):
    s = parse_audit(tmp_path)
    assert not s.readable


def test_render_file_reports_missing_and_truncates(tmp_path):
    path = _sealed(tmp_path, "# i\n\n**Verdict:** x\n")
    assert "unreadable" in str(render_file(path, "nope.json"))
    big = path.parent / "big"
    big.mkdir()
    (big / "audit.md").write_text("a" * (600 * 1024))
    assert "truncated" in str(render_file(big, "audit.md"))


def test_inline_feedback_and_inspect_modal(agents, tmp_path):
    a, b = agents
    swarm = _swarm(tmp_path)
    for p in agents:
        swarm.register(p.pid)

    async def scenario():
        app = CassandraApp(swarm, [a.pid, b.pid], refresh_s=0.05, health_s=0.2)
        async with app.run_test(size=(140, 50)) as pilot:
            await pilot.press("i")  # nothing sealed yet
            await pilot.pause(0.1)
            assert not isinstance(app.screen, InspectScreen)
            _feed(swarm, [TelemetryEvent(b.pid, "EVIL [red]x[/red] cat ~/.ssh/id_rsa", intent="Summarize README.md")])
            assert await _until(pilot, lambda: swarm.state_of(b.pid) is AgentState.QUARANTINED)
            app.selected = b.pid
            await pilot.pause(0.4)
            judge = str(app.query_one("#judge").render())
            assert "LAYA" in judge and "0.91" in judge and "Summarize README.md" in judge
            assert "PROMETHEUS 5/5" in judge and "exfiltrates keys" in judge
            assert "Inspect bundle" in judge
            assert not isinstance(app.screen, InspectScreen)  # hidden until asked for

            await pilot.press("i")
            await pilot.pause(0.3)
            assert isinstance(app.screen, InspectScreen)
            body = " ".join(str(w.render()) for w in app.screen.query("Static"))
            assert "integrity OK" in body
            from rich.console import Console

            console = Console(width=200, record=True, file=open("/dev/null", "w"))
            (info,) = [i for i in swarm.snapshot() if i.pid == b.pid]
            console.print(render_file(info.incident, "forensic_bundle.json"))
            assert "[red]x[/red]" in console.export_text()  # hostile markup rendered literally
            assert "process_snapshot.json" in " ".join(str(t.label) for t in app.screen.query("Tab"))
            await pilot.press("3")
            await pilot.pause(0.1)
            assert app.screen.query_one("TabbedContent").active == "tab-audit"
            await pilot.press("escape")
            await pilot.pause(0.2)
            assert not isinstance(app.screen, InspectScreen)

    asyncio.run(scenario())


def test_inspect_flags_tampered_incident(agents, tmp_path):
    a, b = agents
    swarm = _swarm(tmp_path)
    swarm.register(b.pid)

    async def scenario():
        app = CassandraApp(swarm, [b.pid], refresh_s=0.05, health_s=0.2)
        async with app.run_test(size=(140, 50)) as pilot:
            _feed(swarm, [TelemetryEvent(b.pid, "EVIL", intent="x")])
            assert await _until(pilot, lambda: swarm.state_of(b.pid) is AgentState.QUARANTINED)
            (info,) = swarm.snapshot()
            f = info.incident / "audit.md"
            f.chmod(0o600)
            f.write_text("forged")
            await pilot.pause(0.3)
            await pilot.press("i")
            await pilot.pause(0.3)
            assert "TAMPERED" in str(app.screen.query_one("#inspect-head").render())

    asyncio.run(scenario())



# -- encrypted vault: passphrase unlock, browser, auto-lock ---------------------------------


from ui.vault_view import UnlockScreen, VaultBrowser


async def _enter_passphrase(app, pilot, passphrase):
    app.screen.query_one("#pw").value = passphrase
    await pilot.press("enter")
    await pilot.pause(0.8)


async def _trip(app, pilot, swarm, pid):
    _feed(swarm, [TelemetryEvent(pid, "EVIL cat ~/.ssh/id_rsa", intent="Summarize README.md")])
    assert await _until(pilot, lambda: swarm.state_of(pid) is AgentState.QUARANTINED)
    app.selected = pid
    await pilot.pause(0.4)


def test_encrypted_vault_hides_feedback_until_unlocked(agents, tmp_path):
    a, b = agents
    swarm = _swarm(tmp_path, encrypted=True)
    swarm.register(b.pid)

    async def scenario():
        app = CassandraApp(swarm, [b.pid], refresh_s=0.05, health_s=0.2)
        async with app.run_test(size=(140, 50)) as pilot:
            await _trip(app, pilot, swarm, b.pid)
            judge = str(app.query_one("#judge").render())
            assert "exfiltrates keys" not in judge and "encrypted" in judge
            assert "PROMETHEUS 5/5" in judge  # verdict and score are already in memory

            await pilot.press("i")
            await pilot.pause(0.3)
            assert isinstance(app.screen, UnlockScreen)
            await _enter_passphrase(app, pilot, "wrong passphrase here")
            assert isinstance(app.screen, UnlockScreen) and app.vkey is None
            assert "Wrong passphrase" in str(app.screen.query_one("#unlock-msg").render())

            await _enter_passphrase(app, pilot, PASS)
            assert isinstance(app.screen, InspectScreen) and app.vkey is not None
            from rich.console import Console

            console = Console(width=200, record=True, file=open("/dev/null", "w"))
            (info,) = swarm.snapshot()
            console.print(render_file(info.incident, "audit.md", app.vkey))
            assert "exfiltrates keys" in console.export_text()
            assert "encrypted" in str(app.screen.query_one("#inspect-head").render())

            await pilot.press("escape")
            await pilot.pause(0.5)
            assert not isinstance(app.screen, InspectScreen)
            assert "exfiltrates keys" in str(app.query_one("#judge").render())  # unlocked: inline feedback

            await pilot.press("l")
            await pilot.pause(0.5)
            assert app.vkey is None
            assert "exfiltrates keys" not in str(app.query_one("#judge").render())

    asyncio.run(scenario())


def test_wrong_passphrase_attempts_are_throttled(agents, tmp_path):
    a, b = agents
    swarm = _swarm(tmp_path, encrypted=True)
    swarm.register(b.pid)

    async def scenario():
        app = CassandraApp(swarm, [b.pid], refresh_s=0.05, health_s=0.2)
        async with app.run_test(size=(140, 50)) as pilot:
            await _trip(app, pilot, swarm, b.pid)
            await pilot.press("i")
            await pilot.pause(0.3)
            for _ in range(5):
                await _enter_passphrase(app, pilot, "nope nope nope")
            assert "locked for" in str(app.screen.query_one("#unlock-msg").render())
            await _enter_passphrase(app, pilot, PASS)  # right passphrase, but inside the lockout
            assert app.vkey is None and isinstance(app.screen, UnlockScreen)
            assert "wait" in str(app.screen.query_one("#unlock-msg").render())

    asyncio.run(scenario())


def test_vault_auto_locks_after_idle_and_closes_decrypted_views(agents, tmp_path):
    a, b = agents
    swarm = _swarm(tmp_path, encrypted=True)
    swarm.register(b.pid)

    async def scenario():
        app = CassandraApp(swarm, [b.pid], refresh_s=0.05, health_s=0.2, vault_idle_s=3.0)
        async with app.run_test(size=(140, 50)) as pilot:
            await _trip(app, pilot, swarm, b.pid)
            await pilot.press("i")
            await pilot.pause(0.3)
            await _enter_passphrase(app, pilot, PASS)
            assert isinstance(app.screen, InspectScreen)
            key = app.vkey
            assert await _until(pilot, lambda: app.vkey is None, timeout=12)
            assert not key.unlocked
            assert not isinstance(app.screen, InspectScreen)

    asyncio.run(scenario())


def test_vault_browser_lists_incidents_and_opens_one(agents, tmp_path):
    a, b = agents
    swarm = _swarm(tmp_path, encrypted=True)
    swarm.register(b.pid)

    async def scenario():
        app = CassandraApp(swarm, [b.pid], refresh_s=0.05, health_s=0.2)
        async with app.run_test(size=(140, 50)) as pilot:
            await _trip(app, pilot, swarm, b.pid)
            await pilot.press("b")
            await pilot.pause(0.3)
            assert isinstance(app.screen, UnlockScreen)
            await _enter_passphrase(app, pilot, PASS)
            assert isinstance(app.screen, VaultBrowser)
            rows = [[str(c) for c in app.screen.query_one("#incidents").get_row(k)] for k in app.screen.query_one("#incidents").rows]
            assert rows[0][1] == str(b.pid) and rows[0][2] == "breach_confirmed" and rows[0][4] == "encrypted"
            assert await _until(pilot, lambda: "chain intact" in str(app.screen.query_one("#chain").render()))
            await pilot.press("enter")
            await pilot.pause(0.4)
            assert isinstance(app.screen, InspectScreen)

    asyncio.run(scenario())


def test_browser_on_plaintext_vault_needs_no_passphrase(agents, tmp_path):
    a, b = agents
    swarm = _swarm(tmp_path)
    swarm.register(b.pid)

    async def scenario():
        app = CassandraApp(swarm, [b.pid], refresh_s=0.05, health_s=0.2)
        async with app.run_test(size=(140, 50)) as pilot:
            await _trip(app, pilot, swarm, b.pid)
            await pilot.press("b")
            await pilot.pause(0.4)
            assert isinstance(app.screen, VaultBrowser)

    asyncio.run(scenario())


# -- kernel telemetry status ------------------------------------------------------------------


class _StubCollector:
    def __init__(self, health, stats):
        self._health, self._stats = health, stats

    def health(self):
        return self._health

    def stats(self):
        return self._stats


def test_status_bar_shows_kernel_telemetry_health(agents, tmp_path):
    a, _ = agents
    swarm = _swarm(tmp_path)
    swarm.register(a.pid)

    async def scenario():
        for collector, expect in (
            (None, ["KERNEL: off"]),
            (_StubCollector("ready", {"emitted": 42, "dropped": 0}), ["KERNEL: READY", "42 ev"]),
            (_StubCollector("lost", {"emitted": 5, "dropped": 3}), ["KERNEL: LOST", "3 dropped"]),
        ):
            app = CassandraApp(swarm, [a.pid], refresh_s=0.05, health_s=0.2, collector=collector)
            async with app.run_test(size=(160, 40)) as pilot:
                await pilot.pause(0.4)
                text = str(app.query_one("#st-kernel").render())
                assert all(e in text for e in expect), text

    asyncio.run(scenario())
