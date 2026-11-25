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
