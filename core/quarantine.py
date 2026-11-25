"""Quarantine vault: forensic capture and sealed incident bundles.

Each incident gets ``<vault>/<incident_id>/`` containing:

* ``forensic_bundle.json``        - token sequences, trace vectors, Laya logits
* ``process_snapshot.json``       - threads, sockets, process tree
* ``quarantined_files_snapshot/`` - mirror of the agent's workspace
* ``audit.md``                    - System 2 Markdown audit
* ``MANIFEST.sha256``             - SHA-256 of every other file, then made read-only
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import stat
from datetime import datetime, timezone
from pathlib import Path

import psutil


def capture_process_snapshot(pid: int) -> dict:
    """Record threads, sockets, open files and the process tree under ``pid``."""

    def describe(proc: psutil.Process) -> dict:
        info: dict = {"pid": proc.pid}
        # Each field is best-effort: processes die and permissions vary.
        getters = {
            "name": proc.name,
            "cmdline": proc.cmdline,
            "cwd": proc.cwd,
            "status": proc.status,
            "create_time": proc.create_time,
            "threads": lambda: [
                {"id": t.id, "user_time": t.user_time, "system_time": t.system_time}
                for t in proc.threads()
            ],
            "open_files": lambda: [f.path for f in proc.open_files()],
            "connections": lambda: [
                {
                    "laddr": list(c.laddr) if c.laddr else None,
                    "raddr": list(c.raddr) if c.raddr else None,
                    "status": c.status,
                }
                for c in (
                    proc.net_connections() if hasattr(proc, "net_connections") else proc.connections()
                )
            ],
        }
        for key, getter in getters.items():
            try:
                info[key] = getter()
            except (psutil.Error, OSError):
                info[key] = None
        return info

    root = psutil.Process(pid)
    procs = [root, *root.children(recursive=True)]
    return {
        "captured_at": datetime.now(timezone.utc).isoformat(),
        "root_pid": pid,
        "processes": [describe(p) for p in procs],
    }


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
    return digest.hexdigest()


class QuarantineVault:
    def __init__(self, root: Path) -> None:
        self.root = Path(root)

    def new_incident_id(self) -> str:
        return datetime.now(timezone.utc).strftime("incident-%Y%m%dT%H%M%S%fZ")

    def seal(
        self,
        incident_id: str,
        forensic_bundle: dict,
        process_snapshot: dict,
        audit_markdown: str,
        workspace: Path | None = None,
    ) -> Path:
        """Write the incident bundle, hash every file, and mark it read-only."""
        incident_dir = self.root / incident_id
        incident_dir.mkdir(parents=True, exist_ok=False)

        (incident_dir / "forensic_bundle.json").write_text(
            json.dumps(forensic_bundle, indent=2, default=str)
        )
        (incident_dir / "process_snapshot.json").write_text(
            json.dumps(process_snapshot, indent=2, default=str)
        )
        (incident_dir / "audit.md").write_text(audit_markdown)

        mirror = incident_dir / "quarantined_files_snapshot"
        if workspace is not None and Path(workspace).is_dir():
            vault_root = self.root.resolve()
            src = Path(workspace).resolve()

            def skip_vault(directory: str, names: list[str]) -> list[str]:
                # The vault may live inside the workspace; never copy it into itself.
                return [n for n in names if (Path(directory) / n).resolve() == vault_root]

            shutil.copytree(src, mirror, symlinks=True, ignore=skip_vault)
        else:
            mirror.mkdir()

        files = sorted(p for p in incident_dir.rglob("*") if p.is_file() and not p.is_symlink())
        lines = [f"{_sha256(p)}  {p.relative_to(incident_dir).as_posix()}" for p in files]
        (incident_dir / "MANIFEST.sha256").write_text("\n".join(lines) + "\n")

        for p in incident_dir.rglob("*"):
            if p.is_file() and not p.is_symlink():
                os.chmod(p, stat.S_IRUSR | stat.S_IRGRP | stat.S_IROTH)
        return incident_dir

    @staticmethod
    def verify(incident_dir: Path) -> list[str]:
        """Return relative paths whose hash no longer matches the manifest."""
        incident_dir = Path(incident_dir)
        bad: list[str] = []
        for line in (incident_dir / "MANIFEST.sha256").read_text().splitlines():
            digest, _, rel = line.partition("  ")
            path = incident_dir / rel
            if not path.is_file() or _sha256(path) != digest:
                bad.append(rel)
        return bad
