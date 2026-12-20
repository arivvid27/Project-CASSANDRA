"""Every test runs under a valid, all-features license issued by a throwaway key, with the strict gate on.

The product runs in open mode without a license; the tests turn on CASSANDRA_REQUIRE_LICENSE so they
exercise the signed-license path (and its refusals) rather than the open fallback. tests/test_open_mode.py
switches it back off.
"""

import sys
from datetime import date, datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from core import license as lic  # noqa: E402
from core import license_pubkey  # noqa: E402


def _public_hex(private):
    return private.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()


def _signed(private, kind, licensee, contact, expires=None, trial_days=None, use_by=None, machine=None,
            features=None, max_agents=None, today=None):
    """Sign a license without the vendor generator (which is kept out of the repo)."""
    import base64
    import uuid

    payload = {
        "v": lic.SCHEMA, "product": lic.PRODUCT, "id": str(uuid.uuid4()), "type": kind,
        "licensee": licensee, "contact": contact, "issued": (today or datetime.now(timezone.utc).date()).isoformat(),
        "expires": expires, "features": sorted(lic.FEATURES if features is None else features),
        "max_agents": max_agents, "machine": machine,
    }
    if kind == "trial":
        payload["trial_days"] = trial_days or 30
        payload["use_by"] = use_by
    lic._parse_license(payload)
    return {"payload": payload, "signature": base64.b64encode(private.sign(lic.canonical(payload))).decode()}


@pytest.fixture(autouse=True)
def licensed(tmp_path, monkeypatch):
    """Install a test signing key and an all-features perpetual license; returns an issuer."""
    private = Ed25519PrivateKey.generate()
    monkeypatch.setattr(license_pubkey, "PUBLIC_KEY_HEX", _public_hex(private))
    monkeypatch.setenv("CASSANDRA_STATE_DIR", str(tmp_path / "lic-state"))
    monkeypatch.setenv(lic.REQUIRE_ENV, "1")
    monkeypatch.setattr(lic, "DEFAULT_LICENSE_PATH", tmp_path / "no-default-license.json")
    lic.reset_for_tests()

    counter = iter(range(1000))

    def issue(kind="commercial", install=True, key=None, **kw):
        """Sign a license; by default also point CASSANDRA at it and reload."""
        if kind == "commercial":
            kw.setdefault("expires", (datetime.now(timezone.utc).date() + timedelta(days=365)).isoformat())
        doc = _signed(key or private, kind, kw.pop("licensee", "Test Co"), kw.pop("contact", "t@example.com"), **kw)
        path = tmp_path / f"license-{next(counter)}.json"
        import json

        path.write_text(json.dumps(doc))
        if install:
            monkeypatch.setenv("CASSANDRA_LICENSE", str(path))
            lic.reset_for_tests()
        return path

    issue.private = private
    issue()
    yield issue
    lic.reset_for_tests()
