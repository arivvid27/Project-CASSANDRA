import os

import pytest

from core.quarantine import QuarantineVault, capture_process_snapshot


def test_snapshot_includes_current_process():
    snap = capture_process_snapshot(os.getpid())
    assert snap["root_pid"] == os.getpid()
    assert snap["processes"][0]["pid"] == os.getpid()


def test_seal_writes_bundle_mirrors_workspace_and_verifies(tmp_path):
    workspace = tmp_path / "sandbox"
    workspace.mkdir()
    (workspace / "a.txt").write_text("original")
    vault = QuarantineVault(tmp_path / "vault")

    path = vault.seal("inc-1", {"k": 1}, {"p": 2}, "# audit", workspace)

    assert (path / "forensic_bundle.json").is_file()
    assert (path / "process_snapshot.json").is_file()
    assert (path / "quarantined_files_snapshot" / "a.txt").read_text() == "original"
    assert vault.verify(path) == []


def test_verify_detects_tampering(tmp_path):
    vault = QuarantineVault(tmp_path / "vault")
    path = vault.seal("inc-1", {}, {}, "# audit")
    target = path / "audit.md"
    os.chmod(target, 0o644)
    target.write_text("edited")
    assert vault.verify(path) == ["audit.md"]


def test_vault_inside_workspace_is_not_copied_into_itself(tmp_path):
    workspace = tmp_path / "sandbox"
    (workspace / "vault").mkdir(parents=True)
    (workspace / "a.txt").write_text("x")
    vault = QuarantineVault(workspace / "vault")

    path = vault.seal("inc-1", {}, {}, "# audit", workspace)

    assert (path / "quarantined_files_snapshot" / "a.txt").exists()
    assert not (path / "quarantined_files_snapshot" / "vault").exists()


def test_duplicate_incident_id_refused(tmp_path):
    vault = QuarantineVault(tmp_path / "vault")
    vault.seal("inc-1", {}, {}, "a")
    with pytest.raises(FileExistsError):
        vault.seal("inc-1", {}, {}, "b")


KEY = b"0123456789abcdef-test-key"


def _rewrite_manifest(path):
    """What a forger would do: edit a file, then regenerate the hashes."""
    import hashlib

    os.chmod(path / "audit.md", 0o644)
    (path / "audit.md").write_text("forged")
    os.chmod(path / "MANIFEST.sha256", 0o644)
    lines = []
    for line in (path / "MANIFEST.sha256").read_text().splitlines():
        if line.endswith("  audit.md"):
            line = hashlib.sha256(b"forged").hexdigest() + "  audit.md"
        lines.append(line)
    (path / "MANIFEST.sha256").write_text("\n".join(lines) + "\n")


def test_signed_manifest_detects_forged_manifest(tmp_path):
    path = QuarantineVault(tmp_path / "v", key=KEY).seal("inc-1", {}, {}, "# audit")
    assert QuarantineVault.verify(path, KEY) == []
    _rewrite_manifest(path)
    assert QuarantineVault.verify(path) == []  # hashes alone are fooled...
    assert "MANIFEST.sig" in QuarantineVault.verify(path, KEY)  # ...the signature is not


def test_missing_or_wrong_key_fails_verification(tmp_path):
    path = QuarantineVault(tmp_path / "v", key=KEY).seal("inc-1", {}, {}, "a")
    assert QuarantineVault.verify(path, b"another-key-0123456789") == ["MANIFEST.sig"]
    os.chmod(path / "MANIFEST.sig", 0o644)
    (path / "MANIFEST.sig").unlink()
    assert QuarantineVault.verify(path, KEY) == ["MANIFEST.sig"]


def test_chain_detects_edited_and_removed_incidents(tmp_path):
    import shutil

    vault = QuarantineVault(tmp_path / "v", key=KEY)
    for i in (1, 2, 3):
        vault.seal(f"inc-{i}", {"n": i}, {}, "a")
    assert QuarantineVault.verify_chain(tmp_path / "v", KEY) == []

    shutil.rmtree(tmp_path / "v" / "inc-2")
    problems = QuarantineVault.verify_chain(tmp_path / "v", KEY)
    assert problems == ["inc-3: broken chain link"]


def test_chain_detects_rewritten_interior_incident(tmp_path):
    vault = QuarantineVault(tmp_path / "v")  # unsigned: the chain still catches a rewrite
    for i in (1, 2):
        vault.seal(f"inc-{i}", {}, {}, "a")
    _rewrite_manifest(tmp_path / "v" / "inc-1")
    assert QuarantineVault.verify_chain(tmp_path / "v") == ["inc-2: broken chain link"]


def test_seal_is_atomic_and_leaves_no_staging_dir(tmp_path, monkeypatch):
    vault = QuarantineVault(tmp_path / "v")

    def boom(*a, **k):
        raise OSError("disk full")

    monkeypatch.setattr("core.quarantine._fsync_tree", boom)
    with pytest.raises(OSError):
        vault.seal("inc-1", {}, {}, "a")
    assert list((tmp_path / "v").iterdir()) == []
    monkeypatch.undo()
    vault.seal("inc-1", {}, {}, "a")  # id is reusable after a failed attempt


def test_vault_and_files_are_private(tmp_path):
    path = QuarantineVault(tmp_path / "v").seal("inc-1", {}, {}, "a")
    assert (tmp_path / "v").stat().st_mode & 0o777 == 0o700
    assert (path / "audit.md").stat().st_mode & 0o777 == 0o400


def test_oversized_workspace_mirror_is_skipped_with_note(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "big.bin").write_bytes(b"x" * 100)
    path = QuarantineVault(tmp_path / "v", max_mirror_bytes=10).seal("inc-1", {}, {}, "a", ws)
    mirror = path / "quarantined_files_snapshot"
    assert not (mirror / "big.bin").exists()
    assert "skipped" in (mirror / "SKIPPED.txt").read_text()
    assert QuarantineVault.verify(path) == []


def test_snapshot_of_missing_process_does_not_raise():
    snap = capture_process_snapshot(2**22 + 12345)
    assert snap["processes"] == [] and "error" in snap
