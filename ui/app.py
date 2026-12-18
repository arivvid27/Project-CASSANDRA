"""Textual dashboard: swarm table, live telemetry, and the judge & vault inspector.

The orchestrator runs on its own thread; this app only reads ``snapshot()`` on a timer and
calls the thread-safe operator actions (release / terminate / freeze), so it never blocks
containment and a UI crash cannot unfreeze an agent.
"""

from __future__ import annotations

import threading
import time

from rich.style import Style
from rich.text import Text
from textual import events, on, work
from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.css.query import NoMatches
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import DataTable, Footer, RichLog, Static

from core.orchestrator import AgentInfo, AgentState, SwarmOrchestrator
from core.quarantine import QuarantineVault
from core import license as license_mod
from core.vault_crypto import VaultKey
from ui.inspect import FEEDBACK_LINES, InspectScreen, parse_audit
from ui.vault_view import UnlockScreen, VaultBrowser

STATE_STYLE = {
    AgentState.ACTIVE: "bold green",
    AgentState.FROZEN: "bold yellow",
    AgentState.QUARANTINED: "bold red",
}
PHASE_LABEL = {
    "queued": "AUDIT QUEUED",
    "judging": "JUDGING",
    "sealing": "SEALING",
    "manual": "MANUAL",
    "sealed": "SEALED",
}
HEALTH_STYLE = {"ready": "green", "disabled": "dim", "model missing": "yellow", "unreachable": "red"}


class Confirm(ModalScreen[bool]):
    """Yes/no prompt for destructive operator actions."""

    BINDINGS = [Binding("y", "answer(True)", "Yes"), Binding("n,escape", "answer(False)", "No")]
    DEFAULT_CSS = """
    Confirm { align: center middle; }
    Confirm > Static { width: 60; padding: 1 2; border: thick $error; background: $surface; }
    """

    def __init__(self, question: str) -> None:
        super().__init__()
        self.question = question

    def compose(self) -> ComposeResult:
        yield Static(f"{self.question}\n\n[b]y[/b] confirm   [b]n[/b] cancel")

    def action_answer(self, value: bool) -> None:
        self.dismiss(value)


class CassandraApp(App[None]):
    TITLE = "PROJECT CASSANDRA"
    CSS = """
    #status { height: 3; layout: horizontal; padding: 0 1; }
    #status Static { width: auto; margin-right: 2; border: round $primary; padding: 0 1; }
    #swarm-box { height: 1fr; min-height: 7; border: round $primary; border-title-color: $text; }
    #lower { height: 2fr; }
    #telemetry-box, #judge-box { width: 1fr; border: round $primary; }
    RichLog { height: 1fr; }
    #judge { height: 1fr; padding: 0 1; overflow-y: auto; }
    """
    BINDINGS = [
        Binding("r", "release", "Release (SIGCONT)"),
        Binding("k", "terminate", "Terminate (SIGKILL)"),
        Binding("v", "verify", "Verify Vault"),
        Binding("i", "inspect", "Inspect"),
        Binding("b", "browse", "Browse Vault"),
        Binding("l", "lock", "Lock"),
        Binding("f", "freeze", "Freeze"),
        Binding("q", "quit", "Quit"),
    ]

    def __init__(
        self,
        orchestrator: SwarmOrchestrator,
        pids: list[int],
        refresh_s: float = 0.25,
        health_s: float = 10.0,
        vault_idle_s: float = 300.0,
        collector=None,
    ) -> None:
        super().__init__()
        self.orch = orchestrator
        self.pids = pids
        self.refresh_s = refresh_s
        self.health_s = health_s
        self.selected: int | None = pids[0] if pids else None
        self._health = "..."
        self._feed_len: dict[int, int] = {}
        self._judge_key: object = None
        self._verify_result: dict[int, str] = {}
        self._stop_health = threading.Event()
        self._telemetry_pid: int | None = None
        self._timer = None
        self._idle_timer = None
        self._license_timer = None
        self._license = license_mod.summary()
        self._license_alerted = False
        self.vault_idle_s = vault_idle_s
        self.collector = collector  # telemetry.ebpf.EbpfCollector, or None without --ebpf
        self.vkey: VaultKey | None = None  # unlocked vault key; None = locked
        self.unlock_failures = 0
        self.unlock_blocked_until = 0.0
        self._last_input = time.monotonic()

    # -- layout ----------------------------------------------------------------

    def compose(self) -> ComposeResult:
        with Horizontal(id="status"):
            yield Static("", id="st-src")
            yield Static("", id="st-laya")
            yield Static("", id="st-prom")
            yield Static("", id="st-kernel")
            yield Static("", id="st-lic")
        swarm = Vertical(id="swarm-box")
        swarm.border_title = f"AGENT SWARM ({len(self.pids)} tracked)"
        with swarm:
            yield DataTable(id="swarm", cursor_type="row", zebra_stripes=True)
        with Horizontal(id="lower"):
            tele = Vertical(id="telemetry-box")
            tele.border_title = "LIVE TELEMETRY"
            with tele:
                yield RichLog(id="telemetry", wrap=True, markup=False, max_lines=600)
            judge = Vertical(id="judge-box")
            judge.border_title = "FORENSIC JUDGE & VAULT"
            with judge:
                yield Static("", id="judge")
        yield Footer()

    def on_mount(self) -> None:
        table = self._main().query_one("#swarm", DataTable)
        table.add_columns("PID", "STATE", "STRIKES", "RISK", "INTENT")
        for pid in self.pids:
            table.add_row(str(pid), "", "", "", "", key=str(pid))
        self._timer = self.set_interval(self.refresh_s, self.refresh_view)
        self._idle_timer = self.set_interval(1.0, self._check_idle)
        self._license_timer = self.set_interval(30.0, self._check_license)
        self.poll_health()
        self.refresh_view()

    def on_unmount(self) -> None:
        self._stop_health.set()
        if self._timer is not None:
            self._timer.stop()

    # -- data refresh ----------------------------------------------------------

    @work(thread=True, exclusive=True, group="health")
    def poll_health(self) -> None:
        probe = getattr(self.orch.auditor, "health", None)
        while not self._stop_health.is_set():
            try:
                self._health = probe() if probe else "unknown"
            except Exception:  # noqa: BLE001
                self._health = "unreachable"
            self._stop_health.wait(self.health_s)

    def refresh_view(self) -> None:
        try:
            self._refresh_all()
        except NoMatches:
            pass  # a tick landed while the screen was being torn down

    def _refresh_all(self) -> None:
        infos = {i.pid: i for i in self.orch.snapshot()}
        self._refresh_status()
        self._refresh_table(infos)
        info = infos.get(self.selected) if self.selected is not None else None
        self._refresh_telemetry(info)
        self._refresh_judge(info)

    def _refresh_status(self) -> None:
        latency = self.orch.last_latency_ms
        laya = f"{self.orch.core.scorer_name.upper()}: " + (f"{latency:.0f} ms" if latency else "idle")
        self._main().query_one("#st-src", Static).update(f"SOURCES: {len(self.pids)} log/pipe")
        self._main().query_one("#st-laya", Static).update(laya)
        kernel = Text("KERNEL: off", style="dim")
        if self.collector is not None:
            health = self.collector.health()
            stats = self.collector.stats()
            lost = stats.get("dropped", 0)
            kernel = Text.assemble(
                "KERNEL: ",
                (health.upper(), "green" if health == "ready" else "bold red"),
                (f"  {stats.get('emitted', 0)} ev", ""),
                (f"  {lost} dropped" if lost else "", "bold yellow"),
            )
        self._main().query_one("#st-kernel", Static).update(kernel)
        lic = self._license
        self._main().query_one("#st-lic", Static).update(
            Text.assemble("LICENSE: ", (lic.upper(), "green" if lic.startswith(("COMMERCIAL", "TRIAL")) else "bold red"))
        )
        prom = self._health
        self._main().query_one("#st-prom", Static).update(
            Text.assemble("PROMETHEUS: ", (prom.upper(), HEALTH_STYLE.get(prom, "")))
        )

    def _refresh_table(self, infos: dict[int, AgentInfo]) -> None:
        table = self._main().query_one("#swarm", DataTable)
        for pid in self.pids:
            info = infos.get(pid)
            if info is None:
                continue
            state = Text(info.state.value.upper(), style=STATE_STYLE[info.state])
            if info.phase and info.phase != "sealed":
                state.append(f" ({PHASE_LABEL.get(info.phase, info.phase)})")
            strikes = f"{info.strikes}/{info.max_strikes}" if info.max_strikes else str(info.strikes)
            risk = "-" if info.risk is None else f"{info.risk:.2f}"
            intent = f'"{info.intent}"' if info.intent else ""
            row = str(pid)
            for col, value in zip(("STATE", "STRIKES", "RISK", "INTENT"), (state, strikes, risk, intent)):
                table.update_cell(row, _column_key(table, col), value, update_width=True)

    def _refresh_telemetry(self, info: AgentInfo | None) -> None:
        log = self._main().query_one("#telemetry", RichLog)
        if info is None:
            return
        seen = self._feed_len.get(info.pid, 0)
        feed = info.feed
        if info.pid != self._telemetry_pid:
            log.clear()
            seen = 0
            self._telemetry_pid = info.pid
        # The deque is capped, so once it is full its length stops growing; track by total seen.
        total = self.orch.feed_total(info.pid)
        fresh = feed[max(0, len(feed) - (total - seen)) :] if total > seen else ()
        for kind, text in fresh:
            log.write(Text(f"[!] {text}", style="bold red") if kind == "event" else Text(text))
        self._feed_len[info.pid] = total

    def _refresh_judge(self, info: AgentInfo | None) -> None:
        widget = self._main().query_one("#judge", Static)
        if info is None:
            return
        key = (info.pid, info.state, info.phase, info.verdict, info.audit_score, info.risk, info.incident,
               self._verify_result.get(info.pid), self.vkey is not None)
        if key == self._judge_key:
            return
        self._judge_key = key
        t = Text()
        t.append(f"Agent PID {info.pid}  ", style="bold")
        t.append(f"{info.state.value}", style=STATE_STYLE.get(info.state, ""))
        t.append(f"  {PHASE_LABEL.get(info.phase, info.phase)}\n")
        t.append(f"Intent: {info.intent or '-'}\n\n")
        threshold = self.orch.core.threshold
        if info.risk is None:
            t.append("LAYA  -\n", style="bold")
        else:
            filled = round(info.risk * 10)
            t.append("LAYA  ", style="bold")
            t.append(f"{info.risk:.2f}  ", style="bold red" if info.risk >= threshold else "bold green")
            t.append("\u2587" * filled + "\u2591" * (10 - filled))
            t.append(f"  trips at \u2265 {threshold:.2f}\n", style="dim")
        t.append("\n")
        if info.phase in ("queued", "judging"):
            t.append("PROMETHEUS  judging...\n", style="yellow")
        elif info.incident:
            audit = parse_audit(info.incident, self.vkey)
            score = audit.score or info.audit_score
            score = f" {score}/5" if score else ""
            t.append(f"PROMETHEUS{score}  {audit.verdict or info.verdict}\n", style="bold")
            if audit.locked:
                t.append("Feedback is encrypted. Press i to unlock the vault.\n", style="yellow")
            else:
                lines = audit.feedback.splitlines() or ["(no feedback recorded)"]
                t.append("\n".join(lines[:FEEDBACK_LINES]) + "\n")
                if len(lines) > FEEDBACK_LINES:
                    t.append("... full text in Inspect\n", style="dim")
        elif info.verdict:
            score = f" {info.audit_score}/5" if info.audit_score else ""
            t.append(f"PROMETHEUS{score}  {info.verdict}\n", style="bold")
        if info.incident:
            t.append(f"\nVault: {info.incident.name}", style="bold")
            if info.pid in self._verify_result:
                t.append(f"  {self._verify_result[info.pid]}")
            t.append("\n")
            t.append("[ i  Inspect bundle ]", style=Style(bold=True, reverse=True, meta={"@click": "app.inspect"}))
            t.append("\n")
        widget.update(t)

    # -- selection and actions -------------------------------------------------

    @on(DataTable.RowHighlighted)
    def _row_highlighted(self, event: DataTable.RowHighlighted) -> None:
        if event.row_key is not None and event.row_key.value is not None:
            self.selected = int(event.row_key.value)
            self._judge_key = None

    def _main(self):
        """The dashboard screen; ``App.query_one`` would search a modal if one is open."""
        return self.screen_stack[0]

    def _need_selection(self) -> int | None:
        if self.selected is None:
            self.notify("No agent selected", severity="warning")
        return self.selected

    def _act(self, label: str, fn, pid: int) -> None:
        self.notify(f"{label} PID {pid}: {fn(pid)}")

    def action_release(self) -> None:
        pid = self._need_selection()
        if pid is None:
            return
        info = next((i for i in self.orch.snapshot() if i.pid == pid), None)
        if info and info.state is AgentState.QUARANTINED:
            self.push_screen(
                Confirm(f"PID {pid} is QUARANTINED with a sealed incident.\nRelease it anyway?"),
                lambda ok: ok and self._act("Release", self.orch.release, pid),
            )
        else:
            self._act("Release", self.orch.release, pid)

    def action_terminate(self) -> None:
        pid = self._need_selection()
        if pid is not None:
            self.push_screen(
                Confirm(f"SIGKILL PID {pid} and every child process?"),
                lambda ok: ok and self._act("Terminate", self.orch.terminate_agent, pid),
            )

    def action_freeze(self) -> None:
        pid = self._need_selection()
        if pid is not None:
            self._act("Freeze", self.orch.freeze_now, pid)

    # -- encrypted vault: unlock, inspect, browse, lock ------------------------------------

    async def on_event(self, event: events.Event) -> None:
        if isinstance(event, (events.Key, events.MouseDown)):
            self._last_input = time.monotonic()
        await super().on_event(event)

    def _check_license(self) -> None:
        """Expiry mid-run never abandons the agents being guarded; it is announced and blocks restarts."""
        status = license_mod.current()
        self._license = license_mod.summary(status)
        if not status.valid and not self._license_alerted:
            self._license_alerted = True
            self.notify(
                f"LICENSE INVALID: {status.reason}. Guarding continues for this run; CASSANDRA will not start again.",
                severity="error",
                timeout=30,
            )

    def _check_idle(self) -> None:
        if self.vkey is not None and time.monotonic() - self._last_input > self.vault_idle_s:
            self.lock_vault("idle")

    def lock_vault(self, reason: str = "") -> None:
        """Zero the key and close every screen that shows decrypted data."""
        if self.vkey is not None:
            self.vkey.lock()
            self.vkey = None
            self.notify(f"Vault locked{f' ({reason})' if reason else ''}")
        while isinstance(self.screen, (InspectScreen, VaultBrowser, UnlockScreen)):
            self.pop_screen()
        self._judge_key = None

    def _with_vault(self, then) -> None:
        """Run ``then(vkey)``; asks for the passphrase first if the vault is encrypted and locked."""
        if not self.orch.vault.encrypted:
            then(None)
        elif self.vkey is not None and self.vkey.unlocked:
            then(self.vkey)
        else:
            def unlocked(key: VaultKey | None) -> None:
                if key is None:
                    return
                self.vkey = key
                self._last_input = time.monotonic()
                self._judge_key = None
                then(key)

            self.push_screen(UnlockScreen(self.orch.vault.root), unlocked)

    def open_incident(self, path) -> None:
        """Open the inspector on an incident (used by the browser and the inspect key)."""
        pid = next((i.pid for i in self.orch.snapshot() if i.incident == path), 0)
        if pid == 0:
            pid = parse_audit(path, self.vkey).pid or 0
        self._with_vault(lambda key: self.push_screen(InspectScreen(path, pid, self.orch.vault.key, key)))

    def action_inspect(self) -> None:
        pid = self.selected
        info = next((i for i in self.orch.snapshot() if i.pid == pid), None) if pid is not None else None
        if info is None or info.incident is None:
            self.notify("No sealed incident for the selected agent", severity="warning")
            return
        if isinstance(self.screen, (InspectScreen, UnlockScreen)):
            return
        self.open_incident(info.incident)

    def action_browse(self) -> None:
        if isinstance(self.screen, (VaultBrowser, InspectScreen, UnlockScreen)):
            return
        self._with_vault(lambda key: self.push_screen(VaultBrowser(self.orch.vault, key)))

    def action_lock(self) -> None:
        if self.vkey is None:
            self.notify("Vault is already locked" if self.orch.vault.encrypted else "Vault is not encrypted")
        else:
            self.lock_vault("manual")

    def action_verify(self) -> None:
        pid = self._need_selection()
        if pid is None:
            return
        info = next((i for i in self.orch.snapshot() if i.pid == pid), None)
        if info is None or info.incident is None:
            self.notify(f"PID {pid} has no sealed incident", severity="warning")
            return
        key = self.orch.vault.key
        bad = QuarantineVault.verify(info.incident, key)
        chain = QuarantineVault.verify_chain(self.orch.vault.root, key)
        signed = "signed" if key else "hashes only"
        if bad or chain:
            result = f"TAMPERED ({signed}): " + ", ".join([*bad, *chain])
            self.notify(result, severity="error", timeout=10)
        else:
            result = f"OK ({signed}; chain intact) at {time.strftime('%H:%M:%S')}"
            self.notify(f"Vault {result}")
        self._verify_result[pid] = result
        self._judge_key = None


def _column_key(table: DataTable, label: str):
    for key, column in table.columns.items():
        if str(column.label) == label:
            return key
    raise KeyError(label)
