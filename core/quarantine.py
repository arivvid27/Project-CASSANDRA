"""Quarantine vault: forensic capture and sealed incident bundles.

Each incident gets ``<vault>/<incident_id>/`` containing:

* ``forensic_bundle.json``        - token sequences, trace vectors, Laya logits
* ``process_snapshot.json``       - threads, sockets, process tree
* ``quarantined_files_snapshot/`` - mirror of the agent's workspace
* ``audit.md``                    - System 2 Markdown audit
* ``MANIFEST.sha256``             - SHA-256 of every file & symlink, plus a ``# PREV`` link to
                                   the previous incident's manifest digest (a hash chain)
* ``MANIFEST.sig``                - HMAC-SHA256 of the manifest, only when a vault key is set

In an encrypted vault (see ``core.vault_crypto``) the first four become ``<name>.enc``, the
workspace becomes one ``workspace.tar.enc`` stream, and ``KEY.enc`` holds the wrapped data
key. No plaintext evidence is ever written to disk, not even while staging.

Incidents are assembled in a hidden temp directory and renamed into place, so a crash
never leaves a half-written incident that looks sealed. Files end up mode 0400.
"""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import logging
import os
import shutil
import stat
import tarfile
from datetime import datetime, timezone
from pathlib import Path

import psutil

from .vault_crypto import KEY_FILE, IncidentSealer

log = logging.getLogger("cassandra")

GENESIS = "genesis"
MANIFEST = "MANIFEST.sha256"
SIGNATURE = "MANIFEST.sig"
DEFAULT_MAX_MIRROR_BYTES = 1 << 30


def capture_process_snapshot(pid: int, extra: list[psutil.Process] = ()) -> dict:
    """Record threads, sockets, open files and the process tree under ``pid`` (plus ``extra``, detached from it)."""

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

    try:
        root = psutil.Process(pid)
        procs = [root, *root.children(recursive=True)]
    except psutil.NoSuchProcess:
        return {
            "captured_at": datetime.now(timezone.utc).isoformat(),
            "root_pid": pid,
            "processes": [],
            "error": "process no longer exists",
        }
    procs += [p for p in extra if p.pid not in {q.pid for q in procs}]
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


def _entry_digest(path: Path) -> str:
    """Hash regular file bytes, or the literal target string for symlinks."""
    if path.is_symlink():
        target = os.readlink(path)
        return hashlib.sha256(f"SYMLINK:{target}".encode("utf-8", errors="surrogateescape")).hexdigest()
    return _sha256(path)


def _tree_size(path: Path) -> int:
    """Total bytes of regular files under ``path`` (symlinks are not followed)."""
    total = 0
    for dirpath, _dirs, files in os.walk(path, followlinks=False):
        for name in files:
            try:
                total += os.lstat(os.path.join(dirpath, name)).st_size
            except OSError:
                continue
    return total


def _fsync_tree(root: Path) -> None:
    for p in root.rglob("*"):
        if p.is_file() and not p.is_symlink():
            fd = os.open(p, os.O_RDONLY)
            try:
                os.fsync(fd)
            finally:
                os.close(fd)


def _sign(key: bytes, manifest: bytes) -> str:
    return hmac.new(key, manifest, hashlib.sha256).hexdigest()


def manifest_digest(incident_dir: Path) -> str:
    return _sha256(Path(incident_dir) / MANIFEST)


class QuarantineVault:
    def __init__(
        self,
        root: Path,
        key: bytes | None = None,
        max_mirror_bytes: int | None = DEFAULT_MAX_MIRROR_BYTES,
        public_key: bytes | None = None,
    ) -> None:
        """``key`` signs each manifest with HMAC-SHA256; keep it off the agent's reach.

        ``max_mirror_bytes`` caps the workspace mirror (``None`` = unlimited). With
        ``public_key`` (from ``vault_crypto.load_public``) every incident is encrypted to it.
        """
        self.root = Path(root)
        self.key = key or None
        self.max_mirror_bytes = max_mirror_bytes
        self.public_key = public_key or None

    @property
    def encrypted(self) -> bool:
        return self.public_key is not None

    def new_incident_id(self) -> str:
        return datetime.now(timezone.utc).strftime("incident-%Y%m%dT%H%M%S%fZ")

    def incidents(self) -> list[Path]:
        """Sealed incident directories, oldest first."""
        if not self.root.is_dir():
            return []
        return sorted(
            p for p in self.root.iterdir()
            if p.is_dir() and not p.name.startswith(".") and (p / MANIFEST).is_file()
        )

    def _mirror(self, workspace: Path | None, mirror: Path) -> None:
        if workspace is None or not Path(workspace).is_dir():
            mirror.mkdir()
            return
        vault_root = self.root.resolve()
        src = Path(workspace).resolve()

        def skip_vault(directory: str, names: list[str]) -> list[str]:
            # The vault may live inside the workspace; never copy it into itself.
            return [n for n in names if (Path(directory) / n).resolve() == vault_root]

        if self.max_mirror_bytes is not None and _tree_size(src) > self.max_mirror_bytes:
            mirror.mkdir()
            (mirror / "SKIPPED.txt").write_text(
                f"Workspace mirror skipped: larger than {self.max_mirror_bytes} bytes.\n"
            )
            return
        try:
            shutil.copytree(src, mirror, symlinks=True, ignore=skip_vault)
        except (shutil.Error, OSError) as exc:
            # Keep the incident: a partial mirror plus a note beats losing the evidence.
            mirror.mkdir(exist_ok=True)
            (mirror / "COPY_ERRORS.txt").write_text(f"Workspace mirror incomplete:\n{exc}\n")

    def _mirror_encrypted(self, workspace: Path | None, sealer: IncidentSealer, dst_path: Path) -> None:
        """Stream the workspace as a tar straight into an encrypted file (never plaintext on disk)."""
        notes: dict[str, str] = {}
        src = Path(workspace).resolve() if workspace is not None and Path(workspace).is_dir() else None
        vault_root = self.root.resolve()
        if src is not None and self.max_mirror_bytes is not None and _tree_size(src) > self.max_mirror_bytes:
            notes["SKIPPED.txt"] = f"Workspace mirror skipped: larger than {self.max_mirror_bytes} bytes.\n"
            src = None
        errors: list[str] = []
        with open(dst_path, "wb") as out:
            writer = sealer.writer("workspace.tar", out)
            with tarfile.open(fileobj=writer, mode="w|", format=tarfile.PAX_FORMAT) as tar:
                if src is not None:
                    tar.add(src, arcname="quarantined_files_snapshot", recursive=False)
                    for dirpath, dirs, files in os.walk(src, followlinks=False):
                        dirs[:] = [d for d in dirs if (Path(dirpath) / d).resolve() != vault_root]
                        for name in [*dirs, *files]:
                            path = Path(dirpath) / name
                            arc = "quarantined_files_snapshot/" + path.relative_to(src).as_posix()
                            try:
                                tar.add(path, arcname=arc, recursive=False)
                            except OSError as exc:
                                errors.append(f"{path}: {exc}")
                if errors:
                    notes["COPY_ERRORS.txt"] = "Workspace mirror incomplete:\n" + "\n".join(errors) + "\n"
                for name, text in notes.items():
                    info = tarfile.TarInfo("quarantined_files_snapshot/" + name)
                    data = text.encode()
                    info.size = len(data)
                    tar.addfile(info, io.BytesIO(data))
            writer.close()

    def seal(
        self,
        incident_id: str,
        forensic_bundle: dict,
        process_snapshot: dict,
        audit_markdown: str,
        workspace: Path | None = None,
    ) -> Path:
        """Write the incident bundle atomically, hash and chain it, and mark it read-only."""
        self.root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)
        incident_dir = self.root / incident_id
        if incident_dir.exists():
            raise FileExistsError(incident_dir)
        previous = self.incidents()
        prev_digest = manifest_digest(previous[-1]) if previous else GENESIS

        staging = self.root / f".staging-{incident_id}"
        staging.mkdir(mode=0o700)
        try:
            bundle_json = json.dumps(forensic_bundle, indent=2, default=str)
            snapshot_json = json.dumps(process_snapshot, indent=2, default=str)
            if self.public_key:
                sealer = IncidentSealer(self.public_key, incident_id)
                (staging / KEY_FILE).write_bytes(sealer.key_blob)
                (staging / "forensic_bundle.json.enc").write_bytes(
                    sealer.encrypt("forensic_bundle.json", bundle_json.encode())
                )
                (staging / "process_snapshot.json.enc").write_bytes(
                    sealer.encrypt("process_snapshot.json", snapshot_json.encode())
                )
                (staging / "audit.md.enc").write_bytes(sealer.encrypt("audit.md", audit_markdown.encode()))
                self._mirror_encrypted(workspace, sealer, staging / "workspace.tar.enc")
            else:
                (staging / "forensic_bundle.json").write_text(bundle_json)
                (staging / "process_snapshot.json").write_text(snapshot_json)
                (staging / "audit.md").write_text(audit_markdown)
                self._mirror(workspace, staging / "quarantined_files_snapshot")

            entries = sorted(p for p in staging.rglob("*") if p.is_symlink() or p.is_file())
            file_lines: list[str] = []
            symlink_lines: list[str] = []
            for p in entries:
                rel = p.relative_to(staging).as_posix()
                digest = _entry_digest(p)
                if p.is_symlink():
                    # Comment line keeps `sha256sum -c MANIFEST.sha256` valid for regular files.
                    symlink_lines.append(f"# SYMLINK {digest}  {rel}")
                else:
                    file_lines.append(f"{digest}  {rel}")

            manifest = "\n".join([*file_lines, *symlink_lines, f"# PREV {prev_digest}"]) + "\n"
            (staging / MANIFEST).write_text(manifest)
            if self.key:
                (staging / SIGNATURE).write_text(_sign(self.key, manifest.encode()) + "\n")

            for p in staging.rglob("*"):
                if p.is_file() and not p.is_symlink():
                    os.chmod(p, stat.S_IRUSR)
            _fsync_tree(staging)
            os.rename(staging, incident_dir)
        except BaseException:
            shutil.rmtree(staging, ignore_errors=True)
            raise
        dir_fd = os.open(self.root, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
        if not self.key:
            log.warning("Vault key not set: incident %s is hashed but not signed", incident_id)
        log.error("Manifest digest for %s: %s", incident_id, manifest_digest(incident_dir))
        return incident_dir

    @staticmethod
    def verify(incident_dir: Path, key: bytes | None = None) -> list[str]:
        """Return relative paths that are missing, modified, or unexpectedly added.

        With ``key``, the manifest signature is also required and checked; a bad or
        missing one is reported as ``MANIFEST.sig``. Without a key only the hashes
        are checked, which detects accidents but not a forger who rewrote the manifest.
        """
        incident_dir = Path(incident_dir)
        expected_files: dict[str, str] = {}
        expected_symlinks: dict[str, str] = {}

        manifest_bytes = (incident_dir / MANIFEST).read_bytes()
        for line in manifest_bytes.decode().splitlines():
            if not line.strip():
                continue
            if line.startswith("# SYMLINK "):
                digest, _, rel = line.removeprefix("# SYMLINK ").partition("  ")
                expected_symlinks[rel] = digest
            elif line.startswith("#"):
                continue  # e.g. "# PREV <digest>"
            else:
                digest, _, rel = line.partition("  ")
                expected_files[rel] = digest

        bad: list[str] = []

        if key:
            sig_path = incident_dir / SIGNATURE
            try:
                actual = sig_path.read_text().strip()
            except OSError:
                actual = ""
            if sig_path.is_symlink() or not hmac.compare_digest(actual, _sign(key, manifest_bytes)):
                bad.append(SIGNATURE)

        # 1. Verify all expected regular files (must not have been swapped for a symlink).
        for rel, digest in expected_files.items():
            path = incident_dir / rel
            if path.is_symlink() or not path.is_file() or _sha256(path) != digest:
                bad.append(rel)

        # 2. Verify all expected symlinks and their exact targets.
        for rel, digest in expected_symlinks.items():
            path = incident_dir / rel
            if not path.is_symlink() or _entry_digest(path) != digest:
                bad.append(rel)

        # 3. Detect any unauthorized files or symlinks added after sealing.
        expected_all = set(expected_files) | set(expected_symlinks) | {MANIFEST, SIGNATURE}
        for p in sorted(incident_dir.rglob("*")):
            if p.is_symlink() or p.is_file():
                rel = p.relative_to(incident_dir).as_posix()
                if rel not in expected_all:
                    bad.append(rel)

        return bad

    @staticmethod
    def verify_chain(root: Path, key: bytes | None = None) -> list[str]:
        """Check every incident under ``root`` and the hash links between them.

        Returns problems as ``"<incident>: <what>"``. Detects edited, reordered or
        removed *interior* incidents. Deleting the newest incident is invisible here;
        mirror the manifest digests (logged at seal time) off-box to catch that.
        """
        vault = QuarantineVault(root)
        problems: list[str] = []
        prev = GENESIS
        for inc in vault.incidents():
            for rel in QuarantineVault.verify(inc, key):
                problems.append(f"{inc.name}: {rel}")
            recorded = next(
                (l.removeprefix("# PREV ").strip() for l in (inc / MANIFEST).read_text().splitlines()
                 if l.startswith("# PREV ")),
                None,
            )
            if recorded != prev:
                problems.append(f"{inc.name}: broken chain link")
            prev = manifest_digest(inc)
        return problems
