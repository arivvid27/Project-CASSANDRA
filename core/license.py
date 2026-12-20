"""Offline license verification: signed files, no server, no internet.

A license is JSON ``{"payload": {...}, "signature": "<base64 Ed25519>"}`` signed by the vendor's
private key (see ``tools/license_gen.py``). This module holds only the verification side. It
checks the signature, the dates, an optional machine binding, a trial's 30-day clock, and the
features the license grants.

Open mode: a copy with no license, or whose license does not check out, still runs, with every
feature and no agent cap, so a fresh clone or release works at once. A valid license is still read
and honoured (its caps, its feature list, its expiry shown in the dashboard). Set
``CASSANDRA_REQUIRE_LICENSE=1`` to restore the strict gate for a deployment that must have one. The
legal terms in ``LICENSE`` apply either way; open mode is not a grant of anything beyond them.

An offline check inside readable Python can be edited out by a determined developer; what it
does guarantee is that nobody can *forge* a valid license without the vendor's private key.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import hmac
import json
import os
import threading
import time
from dataclasses import dataclass
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import license_pubkey

PRODUCT = "cassandra"
SCHEMA = 1
FEATURES = ("tui", "ebpf", "vault_encryption")
CLOCK_SKEW_S = 300
STATE_WRITE_EVERY_S = 60
DEFAULT_LICENSE_PATH = Path.home() / ".config" / "cassandra" / "license.json"

REQUIRE_ENV = "CASSANDRA_REQUIRE_LICENSE"

# The license an unlicensed copy runs under: everything on, no cap, never expires.
OPEN_LICENSE = None  # defined below, after License


def license_required() -> bool:
    """True when the strict gate is on (``CASSANDRA_REQUIRE_LICENSE=1``): no valid license, no guard."""
    return os.environ.get(REQUIRE_ENV, "").strip().lower() in ("1", "true", "yes", "on")


# Shown on the lock screen. Put your contact details here (one string per line).
CONTACT_LINES = ["[ contact information goes here ]"]


class LicenseError(RuntimeError):
    """The operation needs a valid license (or a feature or capacity it does not grant)."""


@dataclass(frozen=True)
class License:
    id: str
    type: str  # "commercial" | "trial"
    licensee: str
    contact: str
    issued: date
    expires: date | None
    trial_days: int | None
    use_by: date | None
    machine: str | None
    features: frozenset[str]
    max_agents: int | None


OPEN_LICENSE = License(
    id="open", type="open", licensee="open mode", contact="", issued=date(2000, 1, 1), expires=None,
    trial_days=None, use_by=None, machine=None, features=frozenset(FEATURES), max_agents=None,
)


@dataclass(frozen=True)
class Status:
    valid: bool
    reason: str
    license: License | None = None
    expires_at: float | None = None  # epoch seconds when it stops being valid, None = never
    now: float = 0.0
    open_mode: bool = False  # running without a (valid) license; ``reason`` says why

    @property
    def days_left(self) -> float | None:
        return None if self.expires_at is None else (self.expires_at - self.now) / 86400


# -- encoding ------------------------------------------------------------------------------------


def canonical(payload: dict) -> bytes:
    """The exact bytes that are signed."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def machine_hash(root: Path = Path("/")) -> str | None:
    """Stable per-host id (salted hash of /etc/machine-id), or None if the host has none."""
    for rel in ("etc/machine-id", "var/lib/dbus/machine-id"):
        try:
            raw = (root / rel).read_text().strip()
        except OSError:
            continue
        if raw:
            return hashlib.sha256(f"cassandra-license-v1:{raw}".encode()).hexdigest()
    return None


def _date(value, field: str) -> date | None:
    if value in (None, ""):
        return None
    try:
        return date.fromisoformat(str(value))
    except ValueError as exc:
        raise ValueError(f"bad date in {field!r}") from exc


def _end_of_day(d: date) -> float:
    return datetime(d.year, d.month, d.day, 23, 59, 59, tzinfo=timezone.utc).timestamp()


def _parse_license(payload: dict) -> License:
    if payload.get("v") != SCHEMA or payload.get("product") != PRODUCT:
        raise ValueError("not a CASSANDRA license (wrong schema or product)")
    kind = payload.get("type")
    if kind not in ("commercial", "trial"):
        raise ValueError("unknown license type")
    trial_days = payload.get("trial_days")
    if kind == "trial" and (not isinstance(trial_days, int) or trial_days <= 0):
        raise ValueError("a trial license needs trial_days")
    features = payload.get("features", [])
    if not isinstance(features, list) or not all(isinstance(f, str) for f in features):
        raise ValueError("bad features list")
    cap = payload.get("max_agents")
    if cap is not None and (not isinstance(cap, int) or cap <= 0):
        raise ValueError("bad max_agents")
    issued = _date(payload.get("issued"), "issued")
    if issued is None or not payload.get("id"):
        raise ValueError("license has no id or issue date")
    return License(
        id=str(payload["id"]),
        type=kind,
        licensee=str(payload.get("licensee", "")),
        contact=str(payload.get("contact", "")),
        issued=issued,
        expires=_date(payload.get("expires"), "expires"),
        trial_days=trial_days,
        use_by=_date(payload.get("use_by"), "use_by"),
        machine=payload.get("machine") or None,
        features=frozenset(features),
        max_agents=cap,
    )


def verify_signature(doc: dict, public_key_hex: str) -> bool:
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex))
        key.verify(base64.b64decode(doc["signature"], validate=True), canonical(doc["payload"]))
        return True
    except (InvalidSignature, ValueError, KeyError, TypeError):
        return False


# -- trial state: first run, last seen, tamper-evident ---------------------------------------------


def _state_paths(lic_id: str) -> list[Path]:
    """Two copies of the trial record; the earliest first-run time across them wins."""
    override = os.environ.get("CASSANDRA_STATE_DIR")
    if override:
        return [Path(override) / f"trial-{lic_id}.json", Path(override) / "second" / f".t-{lic_id}"]
    state_home = Path(os.environ.get("XDG_STATE_HOME") or Path.home() / ".local" / "state")
    return [state_home / "cassandra" / f"trial-{lic_id}.json", Path.home() / ".cassandra" / f".t-{lic_id}"]


def _state_key(lic: License, machine: str | None) -> bytes:
    return hashlib.sha256(f"cassandra-trial-v1|{machine or 'any'}|{lic.id}".encode()).digest()


def _mac(key: bytes, lic_id: str, first: float, last: float) -> str:
    return hmac.new(key, f"{lic_id}|{first:.0f}|{last:.0f}".encode(), hashlib.sha256).hexdigest()


def _read_states(lic: License, key: bytes) -> tuple[list[tuple[float, float]], bool]:
    """Valid (first_run, last_seen) pairs found, and whether any copy was tampered with."""
    found, tampered = [], False
    for path in _state_paths(lic.id):
        try:
            rec = json.loads(path.read_text())
        except OSError:
            continue
        except ValueError:
            tampered = True
            continue
        try:
            first, last = float(rec["first_run"]), float(rec["last_seen"])
            if rec.get("id") != lic.id or not hmac.compare_digest(rec["mac"], _mac(key, lic.id, first, last)):
                raise ValueError
        except (KeyError, TypeError, ValueError):
            tampered = True
            continue
        found.append((first, last))
    return found, tampered


def _write_states(lic: License, key: bytes, first: float, last: float) -> None:
    body = json.dumps({"id": lic.id, "first_run": first, "last_seen": last, "mac": _mac(key, lic.id, first, last)})
    for path in _state_paths(lic.id):
        # unique per writer: two processes starting at once must never truncate each other's file
        tmp = path.with_name(f"{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
        try:
            path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w") as fh:
                fh.write(body)
            os.replace(tmp, path)
        except OSError:
            with contextlib.suppress(OSError):
                tmp.unlink()
            continue  # a read-only location must not break a license that is otherwise valid


# -- evaluation ----------------------------------------------------------------------------------


def evaluate(
    text: str,
    now: float | None = None,
    public_key_hex: str | None = None,
    machine: str | None = None,
    touch: bool = True,
) -> Status:
    """Is this license text valid right now, on this machine? Never raises."""
    now = time.time() if now is None else now

    def bad(reason: str, lic: License | None = None) -> Status:
        return Status(False, reason, lic, None, now)

    key_hex = license_pubkey.PUBLIC_KEY_HEX if public_key_hex is None else public_key_hex
    if not key_hex:
        return bad("this copy has no license key built in (run tools/license_gen.py keygen --install)")
    try:
        doc = json.loads(text)
        payload = doc["payload"]
        lic = _parse_license(payload)
    except (ValueError, KeyError, TypeError, AttributeError) as exc:
        return bad(f"license file is not valid: {exc}")
    if not verify_signature(doc, key_hex):
        return bad("license signature is invalid (file altered or issued by someone else)")

    host = machine if machine is not None else machine_hash()
    if lic.machine and lic.machine != host:
        return bad("license is bound to a different machine", lic)
    today = datetime.fromtimestamp(now, timezone.utc).date()
    if lic.issued > today + timedelta(days=1):
        return bad("license is dated in the future (is the system clock correct?)", lic)

    expires_at = _end_of_day(lic.expires) if lic.expires else None
    if lic.type == "trial":
        trial_key = _state_key(lic, lic.machine)
        states, tampered = _read_states(lic, trial_key)
        if tampered:
            return bad("trial record was altered; the trial is treated as used up", lic)
        if states:
            first = min(s[0] for s in states)
            last = max(s[1] for s in states)
        else:
            if lic.use_by and today > lic.use_by:
                return bad(f"this trial offer ended on {lic.use_by.isoformat()}", lic)
            first = last = now
            if touch:
                _write_states(lic, trial_key, first, last)
        if now < last - CLOCK_SKEW_S:
            return bad("system clock was set back; trial suspended", lic)
        end = first + lic.trial_days * 86400
        expires_at = end if expires_at is None else min(expires_at, end)
        if touch and now - last >= STATE_WRITE_EVERY_S:
            _write_states(lic, trial_key, first, max(last, now))

    if expires_at is not None and now > expires_at:
        when = datetime.fromtimestamp(expires_at, timezone.utc).strftime("%Y-%m-%d")
        return bad(f"{'trial' if lic.type == 'trial' else 'license'} expired on {when}", lic)
    return Status(True, "ok", lic, expires_at, now)


def _open_or(status: Status) -> Status:
    """Apply open mode: an invalid or missing license becomes the open license unless the gate is strict."""
    if status.valid or license_required():
        return status
    return Status(True, status.reason, OPEN_LICENSE, None, status.now, open_mode=True)


# -- process-wide active license -----------------------------------------------------------------

_lock = threading.Lock()
_text: str | None = None
_path: Path | None = None
_last: Status | None = None


def find_license_path(explicit: Path | str | None = None) -> Path | None:
    for candidate in (explicit, os.environ.get("CASSANDRA_LICENSE"), DEFAULT_LICENSE_PATH):
        if candidate and Path(candidate).is_file():
            return Path(candidate)
    return None


def activate(path: Path | str | None = None, now: float | None = None) -> Status:
    """Load and check the license. The result is remembered for ``require`` and ``current``."""
    global _text, _path, _last
    found = find_license_path(path)
    with _lock:
        if found is None:
            _text, _path = None, None
            _last = _open_or(Status(False, "no license file found", None, None, time.time() if now is None else now))
            return _last
        try:
            _text, _path = found.read_text(), found
        except (OSError, ValueError) as exc:  # unreadable, a directory, or not text at all
            _text, _path = None, None
            _last = _open_or(Status(False, f"cannot read license: {exc}", None, None, time.time() if now is None else now))
            return _last
        _last = _open_or(evaluate(_text, now))
        return _last


def current(now: float | None = None) -> Status:
    """Re-check the remembered license against the clock (auto-activating if none is loaded)."""
    global _last
    with _lock:
        text = _text
    if text is None:
        return activate(now=now)
    status = _open_or(evaluate(text, now))
    with _lock:
        _last = status
    return status


def require(feature: str | None = None) -> License:
    """Return the active license or raise ``LicenseError``; ``feature`` must also be granted."""
    status = current()
    if not status.valid or status.license is None:
        raise LicenseError(f"CASSANDRA is not licensed: {status.reason}")
    if feature and feature not in status.license.features:
        raise LicenseError(f"your license does not include the {feature!r} feature")
    return status.license


def check_agent_count(count: int) -> None:
    lic = require()
    if lic.max_agents is not None and count > lic.max_agents:
        raise LicenseError(f"your license allows {lic.max_agents} guarded agent(s); {count} requested")


def summary(status: Status | None = None) -> str:
    """One short line for status bars and ``--license-info``."""
    st = status or current()
    if st.open_mode:
        return f"OPEN (no valid license: {st.reason}; all features, no agent cap)"
    if not st.valid or st.license is None:
        return f"UNLICENSED ({st.reason})"
    lic = st.license
    left = st.days_left
    tail = "perpetual" if left is None else f"{max(left, 0):.0f} days left"
    return f"{lic.type.upper()} {lic.licensee} ({tail})"


def reset_for_tests() -> None:
    global _text, _path, _last
    with _lock:
        _text, _path, _last = None, None, None
