"""Passphrase prompt and incident browser for an encrypted quarantine vault."""

from __future__ import annotations

import time
from pathlib import Path

from rich.text import Text
from textual import on, work
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical
from textual.screen import ModalScreen
from textual.widgets import DataTable, Input, Static

from core.quarantine import QuarantineVault
from core.vault_crypto import VaultCryptoError, VaultKey, WrongPassphrase, unlock
from ui.inspect import parse_audit

MAX_FAILURES = 5
LOCKOUT_S = 30.0


class UnlockScreen(ModalScreen["VaultKey | None"]):
    """Masked passphrase prompt. Dismisses with the unlocked key, or None if cancelled."""

    BINDINGS = [Binding("escape", "cancel", "Cancel")]
    DEFAULT_CSS = """
    UnlockScreen { align: center middle; }
    UnlockScreen > Vertical { width: 64; height: auto; padding: 1 2; border: thick $warning; background: $surface; }
    """

    def __init__(self, root: Path) -> None:
        super().__init__()
        self.root = Path(root)

    def compose(self) -> ComposeResult:
        with Vertical():
            yield Static("[b]Vault is encrypted[/b]\nEnter the passphrase to read incidents.")
            yield Input(password=True, placeholder="passphrase", id="pw")
            yield Static("", id="unlock-msg")

    def on_mount(self) -> None:
        self.query_one("#pw", Input).focus()

    def _say(self, text: str, style: str = "") -> None:
        self.query_one("#unlock-msg", Static).update(Text(text, style=style))

    @on(Input.Submitted)
    def _submit(self, event: Input.Submitted) -> None:
        wait = self.app.unlock_blocked_until - time.monotonic()
        if wait > 0:
            self._say(f"Too many wrong attempts; wait {wait:.0f}s", "bold red")
            event.input.value = ""
            return
        passphrase, event.input.value = event.value, ""
        event.input.disabled = True
        self._say("Deriving key...", "yellow")
        self._derive(passphrase)

    @work(thread=True)
    def _derive(self, passphrase: str) -> None:
        try:
            key = unlock(self.root, passphrase)
        except WrongPassphrase:
            self.app.call_from_thread(self._failed, "Wrong passphrase", True)
        except VaultCryptoError as exc:
            self.app.call_from_thread(self._failed, str(exc), False)
        else:
            self.app.call_from_thread(self._unlocked, key)

    def _unlocked(self, key: VaultKey) -> None:
        self.app.unlock_failures = 0
        self.dismiss(key)

    def _failed(self, message: str, count: bool) -> None:
        if count:
            self.app.unlock_failures += 1
            if self.app.unlock_failures >= MAX_FAILURES:
                self.app.unlock_failures = 0
                self.app.unlock_blocked_until = time.monotonic() + LOCKOUT_S
                message = f"Too many wrong attempts; locked for {LOCKOUT_S:.0f}s"
        self._say(message, "bold red")
        field = self.query_one("#pw", Input)
        field.disabled = False
        field.focus()

    def action_cancel(self) -> None:
        self.dismiss(None)


class VaultBrowser(ModalScreen[None]):
    """Every sealed incident, newest first. Enter opens the inspector; Esc closes."""

    BINDINGS = [Binding("escape,b", "close", "Close")]
    DEFAULT_CSS = """
    VaultBrowser { align: center middle; }
    VaultBrowser > Vertical { width: 90%; height: 80%; border: thick $primary; background: $surface; }
    VaultBrowser #vault-head { height: auto; padding: 0 1; }
    """

    def __init__(self, vault: QuarantineVault, vkey: VaultKey | None) -> None:
        super().__init__()
        self.vault = vault
        self.vkey = vkey

    def compose(self) -> ComposeResult:
        head = Text()
        head.append(f"VAULT  {self.vault.root}\n", style="bold")
        head.append("Enter inspect   Esc close   l lock", style="dim")
        with Vertical():
            yield Static(head, id="vault-head")
            yield DataTable(id="incidents", cursor_type="row", zebra_stripes=True)
            yield Static("chain: checking...", id="chain")

    def on_mount(self) -> None:
        table = self.query_one("#incidents", DataTable)
        table.add_columns("Incident", "PID", "Verdict", "Score", "Form")
        for path in reversed(self.vault.incidents()):
            a = parse_audit(path, self.vkey)
            pid = str(a.pid) if a.pid is not None else "-"
            table.add_row(
                path.name,
                pid,
                a.verdict or ("(locked)" if a.locked else "-"),
                f"{a.score}/5" if a.score else "-",
                "encrypted" if (path / "KEY.enc").is_file() else "plaintext",
                key=str(path),
            )
        if not table.row_count:
            self.query_one("#chain", Static).update("No incidents sealed yet.")
        else:
            self._check_chain()

    @work(thread=True)
    def _check_chain(self) -> None:
        problems = QuarantineVault.verify_chain(self.vault.root, self.vault.key)
        signed = "signed" if self.vault.key else "hashes only"
        text = (
            Text(f"chain TAMPERED ({signed}): " + ", ".join(problems[:5]), style="bold red")
            if problems
            else Text(f"chain intact ({signed})", style="green")
        )
        try:
            self.app.call_from_thread(self._show_chain, text)
        except Exception:  # noqa: BLE001 - screen closed while checking
            pass

    def _show_chain(self, text: Text) -> None:
        try:
            self.query_one("#chain", Static).update(text)
        except Exception:  # noqa: BLE001
            pass

    @on(DataTable.RowSelected)
    def _open(self, event: DataTable.RowSelected) -> None:
        if event.row_key.value is not None:
            self.app.open_incident(Path(event.row_key.value))

    def action_close(self) -> None:
        self.dismiss(None)
