"""Workspace snapshots and one-command rollback.

The vault already mirrors the workspace *after* a breach, so if the agent corrupted or deleted
half a repository, a human cleans up. This module keeps a clean checkpoint of the workspace while
the agent runs, so a confirmed breach can be undone with ``cassandra --rollback <incident_id>``.

Backends:

* ``copy``    portable; reflink copies (instant, no extra space) on btrfs/XFS/APFS-style filesystems.
* ``btrfs``   ``btrfs subvolume snapshot`` when the workspace is a subvolume; restore uses reflinks.
* ``overlay`` the agent's writes go to a separate upper layer (OverlayFS mounted over the workspace);
              rollback discards that layer, which is itself the exact diff of everything the agent
              did. Needs root, and must be set up *before* the agent starts: a process that already
              holds the directory open keeps seeing the files underneath and would bypass it, so
              ``overlay`` refuses to mount over a workspace a guarded agent is using.

Checkpoints are refreshed in the background while windows score clean (throttled), and the latest
one is *held* the moment an agent trips, so a rogue action cannot be baked into the checkpoint
that the incident will roll back to. A false alarm releases the hold.

Everything lives under ``<vault>/.rollback/`` (ignored by the vault's incident listing).
"""

from __future__ import annotations

import fcntl
import filecmp
import hashlib
import json
import logging
import os
import shutil
import stat
import subprocess
import threading
import time
from dataclasses import dataclass
from pathlib import Path

log = logging.getLogger("cassandra")

BACKENDS = ("auto", "copy", "btrfs", "overlay")
DEFAULT_MAX_BYTES = 1 << 30
STATE_DIR = ".rollback"


class SnapshotError(RuntimeError):
    pass


# -- tree helpers ----------------------------------------------------------------------------


def tree_size(path: Path) -> int:
    total = 0
    for dirpath, _dirs, files in os.walk(path, followlinks=False):
        for name in files:
            try:
                total += os.lstat(os.path.join(dirpath, name)).st_size
            except OSError:
                pass
    return total


FICLONE = 0x40049409  # ioctl: make dst share src's blocks (btrfs, XFS with reflink)


def _reflink_copy(src: Path, dst: Path) -> None:
    """Copy a file keeping mode and times; share the blocks when the filesystem supports it."""
    try:
        with open(src, "rb") as fin:
            flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(dst, flags, 0o600)
            with os.fdopen(fd, "wb") as fout:
                try:
                    fcntl.ioctl(fout.fileno(), FICLONE, fin.fileno())
                except OSError:
                    shutil.copyfileobj(fin, fout, 1 << 20)
        shutil.copystat(src, dst, follow_symlinks=False)
    except OSError as exc:
        raise SnapshotError(f"cannot copy {src}: {exc}") from exc


def copy_tree(src: Path, dst: Path, skip: set[Path] = frozenset()) -> None:
    """Copy ``src`` to a new directory ``dst`` preserving symlinks, modes and times."""
    dst.mkdir(parents=True)
    shutil.copystat(src, dst, follow_symlinks=False)
    for entry in sorted(os.scandir(src), key=lambda e: e.name):
        path = Path(entry.path)
        if path.resolve() in skip:
            continue
        target = dst / entry.name
        if entry.is_symlink():
            os.symlink(os.readlink(path), target)
        elif entry.is_dir(follow_symlinks=False):
            copy_tree(path, target, skip)
        elif entry.is_file(follow_symlinks=False):
            _reflink_copy(path, target)
        # sockets, fifos and devices cannot be snapshotted; they are left alone


def _remove(path: Path) -> None:
    if path.is_symlink() or not path.is_dir():
        path.unlink(missing_ok=True)
    else:
        shutil.rmtree(path, ignore_errors=False)


def sync_tree(src: Path, dst: Path, skip: set[Path] = frozenset()) -> dict[str, int]:
    """Make ``dst`` identical to ``src`` in place (the directory itself keeps its inode, so an
    agent whose cwd is inside it stays valid). Returns counts of restored/removed/kept entries."""
    stats = {"restored": 0, "removed": 0, "kept": 0}
    wanted = {e.name: e for e in os.scandir(src)}
    for entry in list(os.scandir(dst)):
        path = Path(entry.path)
        if path.resolve() in skip:
            continue
        theirs = wanted.get(entry.name)
        same_kind = theirs is not None and (
            (entry.is_symlink() == theirs.is_symlink())
            and (entry.is_dir(follow_symlinks=False) == theirs.is_dir(follow_symlinks=False))
        )
        if not same_kind:
            _remove(path)
            stats["removed"] += 1
    for name, entry in sorted(wanted.items()):
        source, target = Path(entry.path), dst / name
        if entry.is_symlink():
            if not target.is_symlink() or os.readlink(target) != os.readlink(source):
                if target.exists() or target.is_symlink():
                    _remove(target)
                os.symlink(os.readlink(source), target)
                stats["restored"] += 1
            else:
                stats["kept"] += 1
        elif entry.is_dir(follow_symlinks=False):
            if not target.is_dir():
                target.mkdir()
            sub = sync_tree(source, target, skip)
            for k in stats:
                stats[k] += sub[k]
            shutil.copystat(source, target, follow_symlinks=False)
        elif entry.is_file(follow_symlinks=False):
            if target.is_file() and not target.is_symlink() and _identical(source, target):
                stats["kept"] += 1
                continue
            _reflink_copy(source, target)
            stats["restored"] += 1
    return stats


def _identical(a: Path, b: Path) -> bool:
    sa, sb = a.stat(), b.stat()
    if sa.st_size != sb.st_size or stat.S_IMODE(sa.st_mode) != stat.S_IMODE(sb.st_mode):
        return False
    return filecmp.cmp(a, b, shallow=False)  # an agent can forge mtimes, so compare bytes


# -- manager ---------------------------------------------------------------------------------


@dataclass
class _Workspace:
    path: Path
    key: str
    seq: int = 0
    latest: Path | None = None
    last_taken: float = 0.0
    busy: bool = False
    overlay: Path | None = None  # state dir of a mounted overlay


class SnapshotManager:
    def __init__(
        self,
        vault_root: Path,
        backend: str = "auto",
        interval_s: float = 60.0,
        max_bytes: int | None = DEFAULT_MAX_BYTES,
        clock=time.monotonic,
        run=subprocess.run,
    ) -> None:
        if backend not in BACKENDS:
            raise ValueError(f"snapshot backend must be one of {', '.join(BACKENDS)}")
        if interval_s < 0:
            raise ValueError("interval must be >= 0")
        self.vault_root = Path(vault_root)
        self.state = self.vault_root / STATE_DIR
        self.backend = backend
        self.interval_s = interval_s
        self.max_bytes = max_bytes
        self._clock = clock
        self._run = run
        self._lock = threading.RLock()
        self._spaces: dict[Path, _Workspace] = {}
        self._held: dict[int, tuple[_Workspace, Path | None]] = {}
        self._pinned: set[Path] = set()  # checkpoints that a recorded incident rolls back to
        self._btrfs: set[Path] = set()  # checkpoints that are btrfs subvolumes (deleted differently)

    # -- setup -----------------------------------------------------------------------------

    def _space(self, workspace: Path) -> _Workspace:
        path = Path(workspace).resolve()
        with self._lock:
            ws = self._spaces.get(path)
            if ws is None:
                key = hashlib.sha256(str(path).encode()).hexdigest()[:16]
                ws = self._spaces[path] = _Workspace(path, key)
            return ws

    def _backend_for(self, ws: _Workspace) -> str:
        if self.backend != "auto":
            return self.backend
        if self._is_btrfs_subvolume(ws.path):
            return "btrfs"
        return "copy"

    def _is_btrfs_subvolume(self, path: Path) -> bool:
        try:
            st = path.stat()
            if st.st_ino != 256:  # a btrfs subvolume root always has inode 256
                return False
            out = self._run(["stat", "-f", "-c", "%T", str(path)], capture_output=True, text=True)
            return out.returncode == 0 and out.stdout.strip() == "btrfs"
        except OSError:
            return False

    def protect(self, workspace: Path | None, pids: list[int] = ()) -> bool:
        """Take the baseline checkpoint now (synchronously). False if the workspace cannot be protected."""
        if workspace is None or not Path(workspace).is_dir():
            return False
        ws = self._space(workspace)
        if self._backend_for(ws) == "overlay":
            self._mount_overlay(ws, pids)
            return True
        return self._checkpoint(ws, force=True)

    # -- checkpoints -----------------------------------------------------------------------

    def checkpoint(self, workspace: Path | None) -> None:
        """A window scored clean: refresh the checkpoint in the background (throttled)."""
        if workspace is None or self.backend == "overlay":
            return
        ws = self._space(workspace)
        with self._lock:
            if ws.busy or (ws.latest is not None and self._clock() - ws.last_taken < self.interval_s):
                return
            ws.busy = True
        threading.Thread(target=self._checkpoint_thread, args=(ws,), name="cassandra-snapshot", daemon=True).start()

    def _checkpoint_thread(self, ws: _Workspace) -> None:
        try:
            self._checkpoint(ws, force=True)
        except Exception:  # noqa: BLE001 - a failed refresh keeps the previous checkpoint
            log.exception("workspace checkpoint failed")

    def _checkpoint(self, ws: _Workspace, force: bool = False) -> bool:
        with self._lock:
            ws.busy = True
        try:
            if self.max_bytes is not None and tree_size(ws.path) > self.max_bytes:
                log.warning("workspace %s is larger than %d bytes: not snapshotted (no rollback)", ws.path, self.max_bytes)
                return False
            with self._lock:
                ws.seq += 1
                dest = self.state / ws.key / f"ckpt-{int(time.time())}-{ws.seq}"
            dest.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            os.chmod(self.state, 0o700)
            backend = self._backend_for(ws)
            if backend == "btrfs":
                result = self._run(["btrfs", "subvolume", "snapshot", "-r", str(ws.path), str(dest)],
                                   capture_output=True, text=True)
                if result.returncode:
                    raise SnapshotError(f"btrfs snapshot failed: {result.stderr.strip()}")
                self._btrfs.add(dest)
            else:
                copy_tree(ws.path, dest, skip={self.vault_root.resolve()})
            with self._lock:
                old, ws.latest, ws.last_taken = ws.latest, dest, self._clock()
            if old is not None and old not in self._in_use():
                self._delete_snapshot(old)
            return True
        finally:
            with self._lock:
                ws.busy = False

    def _in_use(self) -> set[Path]:
        with self._lock:
            return {p for _w, p in self._held.values() if p} | self._pinned | {w.latest for w in self._spaces.values() if w.latest}

    def _delete_snapshot(self, path: Path) -> None:
        try:
            if path in self._btrfs:
                self._run(["btrfs", "subvolume", "delete", str(path)], capture_output=True, text=True)
                self._btrfs.discard(path)
            else:
                shutil.rmtree(path, ignore_errors=True)
        except OSError:
            log.warning("could not remove old checkpoint %s", path)

    # -- trip / verdict --------------------------------------------------------------------

    def hold(self, pid: int, workspace: Path | None) -> bool:
        """An agent tripped: pin the latest clean checkpoint so nothing overwrites it."""
        if workspace is None:
            return False
        ws = self._space(workspace)
        with self._lock:
            if self._backend_for(ws) == "overlay":
                self._held[pid] = (ws, None)
                return ws.overlay is not None
            if ws.latest is None:
                log.warning("pid %d tripped but its workspace has no checkpoint yet: no rollback available", pid)
                return False
            self._held[pid] = (ws, ws.latest)
            return True

    def release(self, pid: int) -> None:
        """False alarm: the held checkpoint is no longer needed."""
        with self._lock:
            held = self._held.pop(pid, None)
        if held and held[1] is not None and held[1] not in self._in_use():
            self._delete_snapshot(held[1])

    def commit(self, pid: int, incident_id: str) -> Path | None:
        """Record which checkpoint ``incident_id`` rolls back to. Returns the manifest path."""
        with self._lock:
            held = self._held.pop(pid, None)
        if held is None:
            return None
        ws, snap = held
        backend = self._backend_for(ws)
        record = {
            "incident": incident_id, "pid": pid, "workspace": str(ws.path), "backend": backend,
            "snapshot": str(snap) if snap else None, "overlay": str(ws.overlay) if ws.overlay else None,
            "recorded": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        self.state.mkdir(parents=True, exist_ok=True, mode=0o700)
        manifest = self.state / f"{incident_id}.json"
        tmp = manifest.with_suffix(".tmp")
        tmp.write_text(json.dumps(record, indent=2))
        os.replace(tmp, manifest)
        if snap is not None:  # keep the checkpoint this incident needs out of the refresh/prune cycle
            with self._lock:
                self._pinned.add(snap)
        return manifest

    # -- overlay ---------------------------------------------------------------------------

    def _mount_overlay(self, ws: _Workspace, pids: list[int]) -> None:
        if os.geteuid() != 0:
            raise SnapshotError("--snapshot-workspace overlay needs root (it mounts a filesystem)")
        import psutil

        for pid in pids:
            try:
                proc = psutil.Process(pid)
                inside = [p for p in [proc.cwd(), *(f.path for f in proc.open_files())]
                          if Path(p).resolve() == ws.path or ws.path in Path(p).resolve().parents]
            except (psutil.Error, OSError):
                continue
            if inside:
                raise SnapshotError(
                    f"pid {pid} already uses {ws.path} ({inside[0]}); an overlay mounted now would not apply to it. "
                    "Start the agent after the mount, or use --snapshot-workspace copy"
                )
        base = self.state / ws.key / "overlay"
        for sub in ("upper", "work"):
            (base / sub).mkdir(parents=True, exist_ok=True, mode=0o700)
        self._mount(ws.path, base)
        ws.overlay = base

    def _mount(self, workspace: Path, base: Path) -> None:
        opts = f"lowerdir={workspace},upperdir={base / 'upper'},workdir={base / 'work'}"
        result = self._run(["mount", "-t", "overlay", "cassandra-overlay", "-o", opts, str(workspace)],
                           capture_output=True, text=True)
        if result.returncode:
            raise SnapshotError(f"overlay mount failed: {result.stderr.strip()}")

    def unmount(self) -> None:
        """Detach every overlay this manager mounted (the upper layers stay on disk)."""
        for ws in self._spaces.values():
            if ws.overlay is not None:
                self._run(["umount", str(ws.path)], capture_output=True, text=True)
                ws.overlay = None


# -- rollback --------------------------------------------------------------------------------


@dataclass(frozen=True)
class RollbackReport:
    incident: str
    workspace: str
    backend: str
    restored: int
    removed: int
    kept: int
    dry_run: bool


def _manifest_for(vault_root: Path, incident: str) -> dict:
    incident_id = Path(incident).name
    path = Path(vault_root) / STATE_DIR / f"{incident_id}.json"
    if not path.is_file():
        raise SnapshotError(
            f"no rollback is recorded for {incident_id}: snapshots were off, the workspace was too large, "
            "or the agent tripped before its first checkpoint"
        )
    return json.loads(path.read_text())


def rollback(vault_root: Path, incident: str, dry_run: bool = False, run=subprocess.run) -> RollbackReport:
    """Restore the workspace to the checkpoint recorded for ``incident``.

    The agent should be stopped (it normally is: frozen or killed). Evidence is untouched: the vault
    already holds the post-breach mirror. Files the agent created are removed, deleted ones come back.
    """
    record = _manifest_for(vault_root, incident)
    workspace = Path(record["workspace"])
    vault_resolved = Path(vault_root).resolve()
    if record["backend"] == "overlay":
        return _rollback_overlay(vault_root, record, dry_run, run)
    snap = Path(record["snapshot"] or "")
    if not snap.is_dir():
        raise SnapshotError(f"the checkpoint for {incident} is gone: {snap}")
    if not workspace.is_dir():
        workspace.mkdir(parents=True)
    if dry_run:
        counts = _plan(snap, workspace)
    else:
        counts = sync_tree(snap, workspace, skip={vault_resolved})
    return RollbackReport(record["incident"], str(workspace), record["backend"],
                          counts["restored"], counts["removed"], counts["kept"], dry_run)


def _plan(src: Path, dst: Path) -> dict[str, int]:
    """What ``sync_tree`` would do, without touching anything."""
    counts = {"restored": 0, "removed": 0, "kept": 0}
    theirs = {e.name: e for e in os.scandir(src)}
    mine = {e.name: e for e in os.scandir(dst)} if dst.is_dir() else {}
    counts["removed"] += sum(1 for n in mine if n not in theirs)
    for name, entry in theirs.items():
        target = dst / name
        if entry.is_dir(follow_symlinks=False):
            if target.is_dir() and not target.is_symlink():
                sub = _plan(Path(entry.path), target)
                for k in counts:
                    counts[k] += sub[k]
            else:
                counts["restored"] += 1
        elif target.is_file() and not target.is_symlink() and not entry.is_symlink() and _identical(Path(entry.path), target):
            counts["kept"] += 1
        else:
            counts["restored"] += 1
    return counts


def _rollback_overlay(vault_root: Path, record: dict, dry_run: bool, run) -> RollbackReport:
    workspace, base = Path(record["workspace"]), Path(record["overlay"])
    upper = base / "upper"
    changed = sum(len(f) for _d, _s, f in os.walk(upper))
    if dry_run:
        return RollbackReport(record["incident"], str(workspace), "overlay", 0, changed, 0, True)
    kept = Path(vault_root) / STATE_DIR / f"{record['incident']}-discarded-upper"
    run(["umount", str(workspace)], capture_output=True, text=True)
    shutil.move(str(upper), str(kept))  # the agent's changes stay available as evidence
    shutil.rmtree(base / "work", ignore_errors=True)
    for sub in ("upper", "work"):
        (base / sub).mkdir(mode=0o700)
    opts = f"lowerdir={workspace},upperdir={upper},workdir={base / 'work'}"
    result = run(["mount", "-t", "overlay", "cassandra-overlay", "-o", opts, str(workspace)], capture_output=True, text=True)
    if result.returncode:
        raise SnapshotError(f"overlay remount failed: {result.stderr.strip()}")
    return RollbackReport(record["incident"], str(workspace), "overlay", 0, changed, 0, False)
