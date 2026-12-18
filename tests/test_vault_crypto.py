import io
import os
import tarfile

import pytest

from core import QuarantineVault
from core.vault_crypto import (
    CHUNK,
    KEY_FILE,
    VaultCryptoError,
    WrongPassphrase,
    init_vault,
    load_public,
    sealed_names,
    unlock,
)

PASS = "correct horse battery staple"
SECRET = "SECRET-TOKEN-ssh-rsa-AAAA"


@pytest.fixture(scope="module")
def vault_root(tmp_path_factory):
    root = tmp_path_factory.mktemp("encvault")
    init_vault(root, PASS)
    return root


def _vault(root, key=None, **kw):
    return QuarantineVault(root, key=key, public_key=load_public(root), **kw)


def _seal(vault, ws=None, incident_id="incident-a"):
    return vault.seal(
        incident_id,
        {"telemetry": f"cat {SECRET}", "laya_score": 0.91},
        {"processes": [{"pid": 7}]},
        f"# {incident_id} (PID 7)\n\n**Verdict:** breach_confirmed\n\nleaked {SECRET}\n",
        ws,
    )


def test_init_rejects_short_passphrase_and_existing_vault(tmp_path):
    with pytest.raises(ValueError):
        init_vault(tmp_path / "v", "short")
    init_vault(tmp_path / "v", PASS)
    with pytest.raises(FileExistsError):
        init_vault(tmp_path / "v", PASS)
    assert oct((tmp_path / "v" / ".vault.json").stat().st_mode & 0o777) == "0o600"


def test_unencrypted_vault_has_no_public_key(tmp_path):
    assert load_public(tmp_path) is None


def test_wrong_passphrase_is_rejected(vault_root):
    with pytest.raises(WrongPassphrase):
        unlock(vault_root, "not the passphrase")


def test_sealed_incident_contains_no_plaintext(vault_root, tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "creds.txt").write_text(SECRET)
    inc = _seal(_vault(vault_root), ws)
    assert (inc / KEY_FILE).is_file()
    assert sealed_names(inc) == ["audit.md", "forensic_bundle.json", "process_snapshot.json", "workspace.tar"]
    for p in inc.rglob("*"):
        if p.is_file():
            assert SECRET.encode() not in p.read_bytes(), p.name
    assert not list(vault_root.glob(".staging-*"))


def test_unlock_decrypts_every_file(vault_root, tmp_path):
    ws = tmp_path / "ws"
    (ws / "sub").mkdir(parents=True)
    (ws / "sub" / "a.txt").write_text("alpha")
    os.symlink("sub/a.txt", ws / "link")
    inc = _seal(_vault(vault_root), ws, "incident-b")
    key = unlock(vault_root, PASS)
    assert SECRET in key.read(inc, "audit.md").decode()
    assert b"laya_score" in key.read(inc, "forensic_bundle.json")
    with tarfile.open(fileobj=io.BytesIO(key.read(inc, "workspace.tar"))) as tar:
        names = tar.getnames()
        assert "quarantined_files_snapshot/sub/a.txt" in names
        assert tar.getmember("quarantined_files_snapshot/link").issym()
        assert tar.extractfile("quarantined_files_snapshot/sub/a.txt").read() == b"alpha"


def test_vault_inside_workspace_is_not_archived(tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "f.txt").write_text("x")
    root = ws / "vault"
    init_vault(root, PASS)
    inc = _seal(_vault(root), ws)
    names = tarfile.open(fileobj=io.BytesIO(unlock(root, PASS).read(inc, "workspace.tar"))).getnames()
    assert not any("vault" in n for n in names)


def test_oversized_workspace_is_skipped_with_note(vault_root, tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "big").write_bytes(b"x" * 100)
    inc = _seal(_vault(vault_root, max_mirror_bytes=10), ws, "incident-c")
    names = tarfile.open(fileobj=io.BytesIO(unlock(vault_root, PASS).read(inc, "workspace.tar"))).getnames()
    assert "quarantined_files_snapshot/SKIPPED.txt" in names
    assert "quarantined_files_snapshot/big" not in names


def test_locked_key_cannot_read(vault_root):
    inc = _seal(_vault(vault_root), None, "incident-d")
    key = unlock(vault_root, PASS)
    key.lock()
    assert not key.unlocked
    with pytest.raises(VaultCryptoError):
        key.read(inc, "audit.md")


def test_manifest_verifies_without_the_passphrase_and_detects_tampering(vault_root):
    hmac_key = b"0123456789abcdef-hmac"
    inc = _seal(_vault(vault_root, key=hmac_key), None, "incident-e")
    assert QuarantineVault.verify(inc, hmac_key) == []
    f = inc / "audit.md.enc"
    f.chmod(0o600)
    f.write_bytes(f.read_bytes()[:-1] + b"\x00")
    assert "audit.md.enc" in QuarantineVault.verify(inc, hmac_key)


def test_ciphertext_tampering_fails_authentication(vault_root):
    inc = _seal(_vault(vault_root), None, "incident-f")
    key = unlock(vault_root, PASS)
    f = inc / "audit.md.enc"
    f.chmod(0o600)
    good = f.read_bytes()
    f.write_bytes(good[:10] + bytes([good[10] ^ 1]) + good[11:])
    with pytest.raises(VaultCryptoError):
        key.read(inc, "audit.md")


def test_files_cannot_be_swapped_between_incidents_or_names(vault_root):
    a = _seal(_vault(vault_root), None, "incident-g1")
    b = _seal(_vault(vault_root), None, "incident-g2")
    key = unlock(vault_root, PASS)
    for src_dir, name in ((b, "audit.md"),):
        (a / "audit.md.enc").chmod(0o600)
        (a / "audit.md.enc").write_bytes((src_dir / f"{name}.enc").read_bytes())
    with pytest.raises(VaultCryptoError):
        key.read(a, "audit.md")
    (a / "forensic_bundle.json.enc").chmod(0o600)
    (a / "forensic_bundle.json.enc").write_bytes((b / "process_snapshot.json.enc").read_bytes())
    with pytest.raises(VaultCryptoError):
        key.read(a, "forensic_bundle.json")


def test_large_file_roundtrip_and_truncation_at_chunk_boundary(vault_root, tmp_path):
    ws = tmp_path / "ws"
    ws.mkdir()
    (ws / "big.bin").write_bytes(os.urandom(CHUNK * 2 + 123))
    inc = _seal(_vault(vault_root), ws, "incident-h")
    key = unlock(vault_root, PASS)
    tar = tarfile.open(fileobj=io.BytesIO(key.read(inc, "workspace.tar")))
    assert len(tar.extractfile("quarantined_files_snapshot/big.bin").read()) == CHUNK * 2 + 123

    f = inc / "workspace.tar.enc"
    f.chmod(0o600)
    data = f.read_bytes()
    f.write_bytes(data[: 4 + (CHUNK + 16)])  # cut cleanly after the first full chunk
    with pytest.raises(VaultCryptoError):
        key.read(inc, "workspace.tar")


def test_key_from_another_vault_cannot_open_incident(vault_root, tmp_path):
    inc = _seal(_vault(vault_root), None, "incident-i")
    other = tmp_path / "other"
    init_vault(other, PASS)
    with pytest.raises(VaultCryptoError):
        unlock(other, PASS).read(inc, "audit.md")


def test_corrupt_meta_raises_instead_of_falling_back_to_plaintext(tmp_path):
    (tmp_path / ".vault.json").write_text("{not json")
    with pytest.raises(VaultCryptoError):
        load_public(tmp_path)
