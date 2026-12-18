"""At-rest encryption for quarantine incidents.

Sealing needs no secret. ``init_vault`` creates an X25519 key pair once: the public half is
stored in ``<vault>/.vault.json`` and the private half is stored there too, encrypted under a
key derived from the operator's passphrase with scrypt. Each incident then gets a random
data key; the incident's files are encrypted with AES-256-GCM under per-file subkeys, and the
data key is wrapped to the vault's public key (``KEY.enc``, ECIES-style). So the running
daemon, and anything that compromises it, can write new incidents but cannot read old ones.
Reading needs the passphrase (``unlock``).

Encrypted file layout: ``b"CSV1"`` then 1 MiB chunks, each ``AES-GCM(chunk)``; the nonce holds
a chunk counter and a "final chunk" flag, so reordering, truncation and extension all fail
authentication. The AAD binds every file to its incident id and name.

Python cannot reliably wipe decrypted data from memory. ``VaultKey.lock`` zeroes the private
key buffer it owns, which is the best that can be done.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import secrets
from pathlib import Path

from . import license as license_mod
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

META_NAME = ".vault.json"
KEY_FILE = "KEY.enc"
ENC_SUFFIX = ".enc"
MIN_PASSPHRASE_LEN = 12

_FILE_MAGIC = b"CSV1"
_KEY_MAGIC = b"CSK1"
_META_AAD = b"cassandra-vault-meta-v1"
CHUNK = 1 << 20
_TAG = 16
_SCRYPT = {"n": 1 << 16, "r": 8, "p": 1}


class VaultCryptoError(Exception):
    """The vault's encryption metadata or an encrypted file is unusable."""


class WrongPassphrase(VaultCryptoError):
    pass


def _kdf(passphrase: str, salt: bytes, n: int, r: int, p: int) -> bytes:
    return hashlib.scrypt(passphrase.encode(), salt=salt, n=n, r=r, p=p, maxmem=256 * 1024 * 1024, dklen=32)


def _public_bytes(key: X25519PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def fingerprint(public: bytes) -> str:
    return hashlib.sha256(public).hexdigest()[:16]


def _hkdf(secret: bytes, info: bytes, salt: bytes | None = None) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=info).derive(secret)


# -- vault metadata ------------------------------------------------------------------------


def _meta_path(root: Path) -> Path:
    return Path(root) / META_NAME


def init_vault(root: Path, passphrase: str) -> str:
    """Create the vault key pair under ``root``. Returns the public-key fingerprint."""
    license_mod.require("vault_encryption")
    if len(passphrase) < MIN_PASSPHRASE_LEN:
        raise ValueError(f"passphrase must be at least {MIN_PASSPHRASE_LEN} characters")
    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    os.chmod(root, 0o700)
    meta = _meta_path(root)
    if meta.exists():
        raise FileExistsError(f"{meta} already exists; refusing to replace the vault key")

    private = X25519PrivateKey.generate()
    private_raw = private.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    public = _public_bytes(private.public_key())
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    wrapped = AESGCM(_kdf(passphrase, salt, **_SCRYPT)).encrypt(nonce, private_raw, _META_AAD + public)
    doc = {
        "version": 1,
        "kdf": {"name": "scrypt", **_SCRYPT, "salt": salt.hex()},
        "public_key": public.hex(),
        "wrapped_private_key": (nonce + wrapped).hex(),
        "fingerprint": fingerprint(public),
    }
    tmp = meta.with_name(META_NAME + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(json.dumps(doc, indent=2) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
    os.rename(tmp, meta)
    return doc["fingerprint"]


def _load_meta(root: Path) -> dict | None:
    path = _meta_path(root)
    if not path.exists():
        return None
    try:
        doc = json.loads(path.read_text())
        bytes.fromhex(doc["public_key"])
        bytes.fromhex(doc["wrapped_private_key"])
        bytes.fromhex(doc["kdf"]["salt"])
        int(doc["kdf"]["n"]), int(doc["kdf"]["r"]), int(doc["kdf"]["p"])
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise VaultCryptoError(f"{path} is corrupt: {exc}") from exc
    return doc


def load_public(root: Path) -> bytes | None:
    """The vault's public key, or None when the vault is not encrypted. Raises if corrupt."""
    doc = _load_meta(root)
    return bytes.fromhex(doc["public_key"]) if doc else None


def is_encrypted_incident(incident_dir: Path) -> bool:
    return (Path(incident_dir) / KEY_FILE).is_file()


# -- sealing -------------------------------------------------------------------------------


def _nonce(counter: int, final: bool) -> bytes:
    return (1 if final else 0).to_bytes(4, "big") + counter.to_bytes(8, "big")


class ChunkWriter:
    """File-like object that encrypts what is written to it into ``dst``."""

    def __init__(self, dst, key: bytes, aad: bytes) -> None:
        self._dst, self._aes, self._aad = dst, AESGCM(key), aad
        self._buf = bytearray()
        self._counter = 0
        self._closed = False
        dst.write(_FILE_MAGIC)

    def write(self, data) -> int:
        if self._closed:
            raise ValueError("write to closed ChunkWriter")
        self._buf += data
        while len(self._buf) > CHUNK:  # keep the tail: the final chunk must carry the flag
            self._emit(bytes(self._buf[:CHUNK]), final=False)
            del self._buf[:CHUNK]
        return len(data)

    def _emit(self, chunk: bytes, final: bool) -> None:
        self._dst.write(self._aes.encrypt(_nonce(self._counter, final), chunk, self._aad))
        self._counter += 1

    def flush(self) -> None:
        pass

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._emit(bytes(self._buf), final=True)
            self._buf.clear()


class IncidentSealer:
    """Encrypts one incident's files to the vault's public key."""

    def __init__(self, public: bytes, incident_id: str) -> None:
        self.incident_id = incident_id
        self._dek = secrets.token_bytes(32)
        eph = X25519PrivateKey.generate()
        eph_pub = _public_bytes(eph.public_key())
        shared = eph.exchange(X25519PublicKey.from_public_bytes(public))
        wrap_key = _hkdf(shared, b"cassandra-wrap-v1", salt=eph_pub + public)
        nonce = secrets.token_bytes(12)
        aad = incident_id.encode() + b"|" + fingerprint(public).encode()
        self.key_blob = _KEY_MAGIC + eph_pub + nonce + AESGCM(wrap_key).encrypt(nonce, self._dek, aad)

    def _file_key(self, name: str) -> bytes:
        return _hkdf(self._dek, b"file:" + name.encode())

    def _aad(self, name: str) -> bytes:
        return f"{self.incident_id}|{name}".encode()

    def writer(self, name: str, dst) -> ChunkWriter:
        return ChunkWriter(dst, self._file_key(name), self._aad(name))

    def encrypt(self, name: str, data: bytes) -> bytes:
        out = io.BytesIO()
        w = self.writer(name, out)
        w.write(data)
        w.close()
        return out.getvalue()


# -- unlocking and reading -----------------------------------------------------------------


class VaultKey:
    """The unlocked private key. ``lock`` zeroes it; every read fails afterwards."""

    def __init__(self, private: bytes, public: bytes) -> None:
        self._private = bytearray(private)
        self.public = public

    @property
    def unlocked(self) -> bool:
        return self._private is not None

    def lock(self) -> None:
        if self._private is not None:
            for i in range(len(self._private)):
                self._private[i] = 0
            self._private = None

    def _dek(self, incident_dir: Path) -> bytes:
        if self._private is None:
            raise VaultCryptoError("vault is locked")
        blob = (incident_dir / KEY_FILE).read_bytes()
        if len(blob) < 4 + 32 + 12 + 32 + _TAG or blob[:4] != _KEY_MAGIC:
            raise VaultCryptoError(f"{incident_dir.name}: malformed {KEY_FILE}")
        eph_pub, nonce, wrapped = blob[4:36], blob[36:48], blob[48:]
        try:
            shared = X25519PrivateKey.from_private_bytes(bytes(self._private)).exchange(
                X25519PublicKey.from_public_bytes(eph_pub)
            )
            wrap_key = _hkdf(shared, b"cassandra-wrap-v1", salt=eph_pub + self.public)
            aad = incident_dir.name.encode() + b"|" + fingerprint(self.public).encode()
            return AESGCM(wrap_key).decrypt(nonce, wrapped, aad)
        except (InvalidTag, ValueError) as exc:
            raise VaultCryptoError(f"{incident_dir.name}: not encrypted to this vault key") from exc

    def decrypt_to(self, incident_dir: Path, name: str, dst, limit: int | None = None) -> None:
        """Decrypt ``<name>.enc`` into ``dst``; raises VaultCryptoError on any tampering."""
        incident_dir = Path(incident_dir)
        dek = self._dek(incident_dir)
        aes = AESGCM(_hkdf(dek, b"file:" + name.encode()))
        aad = f"{incident_dir.name}|{name}".encode()
        written = 0
        with open(incident_dir / (name + ENC_SUFFIX), "rb") as src:
            if src.read(4) != _FILE_MAGIC:
                raise VaultCryptoError(f"{name}: bad header")
            counter = 0
            chunk = src.read(CHUNK + _TAG)
            while True:
                nxt = src.read(CHUNK + _TAG) if len(chunk) == CHUNK + _TAG else b""
                final = not nxt
                try:
                    plain = aes.decrypt(_nonce(counter, final), chunk, aad)
                except InvalidTag as exc:
                    raise VaultCryptoError(f"{name}: authentication failed (modified or truncated)") from exc
                written += len(plain)
                if limit is not None and written > limit:
                    dst.write(plain[: len(plain) - (written - limit)])
                    return
                dst.write(plain)
                if final:
                    return
                chunk, counter = nxt, counter + 1

    def read(self, incident_dir: Path, name: str, limit: int | None = None) -> bytes:
        out = io.BytesIO()
        self.decrypt_to(incident_dir, name, out, limit)
        return out.getvalue()


def unlock(root: Path, passphrase: str) -> VaultKey:
    doc = _load_meta(root)
    if doc is None:
        raise VaultCryptoError(f"{root} is not an encrypted vault (no {META_NAME})")
    public = bytes.fromhex(doc["public_key"])
    kdf = doc["kdf"]
    blob = bytes.fromhex(doc["wrapped_private_key"])
    try:
        key = _kdf(passphrase, bytes.fromhex(kdf["salt"]), int(kdf["n"]), int(kdf["r"]), int(kdf["p"]))
        private = AESGCM(key).decrypt(blob[:12], blob[12:], _META_AAD + public)
    except InvalidTag as exc:
        raise WrongPassphrase("wrong passphrase") from exc
    except (ValueError, MemoryError) as exc:
        raise VaultCryptoError(f"cannot derive key: {exc}") from exc
    return VaultKey(private, public)


def sealed_names(incident_dir: Path) -> list[str]:
    """Logical names of the encrypted files in an incident (without ``.enc``)."""
    return sorted(p.name[: -len(ENC_SUFFIX)] for p in Path(incident_dir).glob("*" + ENC_SUFFIX) if p.name != KEY_FILE)
