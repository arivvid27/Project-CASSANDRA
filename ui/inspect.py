"""Read-only viewer for a sealed incident, plus the audit.md summary shown inline.

Everything rendered here comes from files an untrusted agent influenced (telemetry, process
names, model output), so it is only ever shown as literal ``Text``/``Syntax``, never as markup.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path

from rich.syntax import Syntax
from rich.text import Text
from textual.app import ComposeResult
from textual.binding import Binding
from textual.containers import Vertical, VerticalScroll
from textual.screen import ModalScreen
from textual.widgets import Static, TabbedContent, TabPane

from core.quarantine import QuarantineVault
from core.vault_crypto import ENC_SUFFIX, VaultCryptoError, VaultKey

MAX_VIEW_BYTES = 512 * 1024
FEEDBACK_LINES = 6

FILES = (
    ("tab-bundle", "forensic_bundle.json", "1"),
    ("tab-process", "process_snapshot.json", "2"),
    ("tab-audit", "audit.md", "3"),
)

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")
_VERDICT = re.compile(r"^\*\*Verdict:\*\*\s*(\S+)", re.MULTILINE)
_SCORE = re.compile(r"^\*\*Score:\*\*\s*(\d)/5\s*", re.MULTILINE)
_HEADER = re.compile(r"\A#[^\n]*\n+")
_HEADER_PID = re.compile(r"\A#[^\n]*\(PID (\d+)\)")


def clean(text: str) -> str:
    """Drop terminal control characters (keeps newline and tab)."""
    return _CONTROL.sub("�", text)


@dataclass(frozen=True)
class AuditSummary:
    verdict: str
    score: int | None
    feedback: str  # Prometheus's written reasoning, or the failure text when it failed closed
    readable: bool = True
    pid: int | None = None
    locked: bool = False  # encrypted, and the vault is not unlocked


class Locked(Exception):
    """The file is encrypted and no unlocked vault key was supplied."""


def read_sealed(incident: Path, name: str, vkey: VaultKey | None = None, limit: int | None = None) -> bytes:
    """Bytes of a sealed file, decrypting ``<name>.enc`` when the incident is encrypted."""
    incident = Path(incident)
    plain = incident / name
    if plain.is_file():
        with open(plain, "rb") as fh:
            return fh.read() if limit is None else fh.read(limit)
    if (incident / (name + ENC_SUFFIX)).is_file():
        if vkey is None or not vkey.unlocked:
            raise Locked(name)
        return vkey.read(incident, name, limit)
    raise FileNotFoundError(plain)


def parse_audit(path: Path, vkey: VaultKey | None = None) -> AuditSummary:
    """Pull the verdict, score and feedback paragraph out of a sealed ``audit.md``."""
    try:
        raw = read_sealed(Path(path), "audit.md", vkey).decode(errors="replace")
    except Locked:
        return AuditSummary("", None, "", locked=True)
    except (OSError, VaultCryptoError) as exc:
        return AuditSummary("", None, f"audit.md unreadable: {exc}", readable=False)
    raw = clean(raw)
    verdict = m.group(1) if (m := _VERDICT.search(raw)) else ""
    pid = int(m.group(1)) if (m := _HEADER_PID.match(raw)) else None
    body = _HEADER.sub("", raw, count=1)
    body = _VERDICT.sub("", body, count=1).strip()
    score = None
    if m := _SCORE.search(body):
        score = int(m.group(1))
        body = (body[: m.start()] + body[m.end() :]).strip()
    return AuditSummary(verdict, score, body, pid=pid)


def _read(incident: Path, name: str, vkey: VaultKey | None) -> tuple[str, bool]:
    """File text, truncated for display. Returns (text, truncated)."""
    data = read_sealed(incident, name, vkey, MAX_VIEW_BYTES + 1)
    return data[:MAX_VIEW_BYTES].decode("utf-8", errors="replace"), len(data) > MAX_VIEW_BYTES


def render_file(incident: Path, name: str, vkey: VaultKey | None = None):
    """A rich renderable for one sealed file; failures are shown, never raised."""
    try:
        text, truncated = _read(Path(incident), name, vkey)
    except Locked:
        return Text(f"{name} is encrypted: unlock the vault to read it", style="bold yellow")
    except (OSError, VaultCryptoError) as exc:
        return Text(f"{name} unreadable: {exc}", style="bold red")
    notice = f"\n\n[... truncated at {MAX_VIEW_BYTES // 1024} KB; open the file for the rest ...]" if truncated else ""
    if name.endswith(".json") and not truncated:
        try:
            pretty = json.dumps(json.loads(text), indent=2, default=str)
        except ValueError:
            pretty = None
        if pretty is not None:
            return Syntax(clean(pretty), "json", word_wrap=True, background_color="default")
    return Text(clean(text) + notice)


class InspectScreen(ModalScreen[None]):
    """Tabbed, scrollable view of one incident's sealed files. Esc closes it."""

    BINDINGS = [
        Binding("escape,i", "close", "Close"),
        Binding("1", "tab('tab-bundle')", "Bundle"),
        Binding("2", "tab('tab-process')", "Process"),
        Binding("3", "tab('tab-audit')", "Audit"),
    ]
    DEFAULT_CSS = """
    InspectScreen { align: center middle; }
    InspectScreen > Vertical { width: 90%; height: 90%; border: thick $primary; background: $surface; }
    InspectScreen #inspect-head { height: auto; padding: 0 1; }
    InspectScreen VerticalScroll { padding: 0 1; }
    """

    def __init__(self, incident: Path, pid: int, key: bytes | None, vkey: VaultKey | None = None) -> None:
        super().__init__()
        self.incident = Path(incident)
        self.pid = pid
        self.key = key
        self.vkey = vkey

    def compose(self) -> ComposeResult:
        bad = QuarantineVault.verify(self.incident, self.key)
        head = Text()
        head.append(f"PID {self.pid}  {self.incident.name}   ", style="bold")
        if bad:
            head.append("TAMPERED: " + ", ".join(bad), style="bold red")
        else:
            head.append("integrity OK (" + ("signed" if self.key else "hashes only") + ")", style="green")
        if (self.incident / "KEY.enc").is_file():
            head.append("  encrypted", style="cyan")
        head.append("\nEsc close   1/2/3 or ←/→ switch tab", style="dim")
        with Vertical():
            yield Static(head, id="inspect-head")
            with TabbedContent(initial="tab-bundle"):
                for tab_id, name, _ in FILES:
                    with TabPane(name, id=tab_id), VerticalScroll():
                        yield Static(render_file(self.incident, name, self.vkey), markup=False)

    def action_close(self) -> None:
        self.dismiss(None)

    def on_unmount(self) -> None:
        # Drop the decrypted text. Python cannot scrub memory, but nothing keeps a reference.
        try:
            for widget in self.query(Static):
                widget.update("")
        except Exception:  # noqa: BLE001 - already tearing down
            pass
        self.vkey = None

    def action_tab(self, tab_id: str) -> None:
        self.query_one(TabbedContent).active = tab_id
