"""Runtime settings for Project CASSANDRA."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

RISK_THRESHOLD = 0.75
OLLAMA_URL = "http://localhost:11434"
# Official prometheus-eval/prometheus-7b-v2.0, built with deploy/ollama/Modelfile.
PROMETHEUS_MODEL = "prometheus-7b-v2.0"
LAYA_MODEL = "convaiinnovations/laya"

_TRUE_VALUES = {"1", "true", "yes", "on"}
_FALSE_VALUES = {"0", "false", "no", "off", ""}


def _parse_bool(raw: str, name: str) -> bool:
    normalized = raw.strip().lower()
    if normalized in _TRUE_VALUES:
        return True
    if normalized in _FALSE_VALUES:
        return False
    raise ValueError(f"Invalid boolean for {name}: {raw!r}")


@dataclass(frozen=True)
class Settings:
    risk_threshold: float = RISK_THRESHOLD
    ollama_url: str = OLLAMA_URL
    prometheus_model: str = PROMETHEUS_MODEL
    laya_model: str = LAYA_MODEL
    # System 2 backend: "ollama" (local, default) or "openai" (any OpenAI-compatible /chat/completions endpoint).
    audit_backend: str = "ollama"
    audit_url: str = ""  # for "openai": e.g. https://api.groq.com/openai/v1 (default: the Ollama URL is not reused)
    audit_api_key: str = field(default="", repr=False)
    audit_allow_insecure: bool = False
    vault_dir: Path = Path("quarantine_vault")
    audit_timeout_s: float = 180.0
    # How long Ollama keeps the auditor in RAM after a request ("0" unloads immediately).
    audit_keep_alive: str = "5m"
    # Context window requested for the audit; Ollama's default would silently truncate the telemetry.
    audit_num_ctx: int = 8192
    # Prometheus scores 1-5; at or above this the audit confirms a breach.
    breach_score: int = 4
    # Consecutive/total false-alarm trips before escalating to quarantine (0 = disabled).
    max_strikes: int = 0
    # Frozen agents allowed to wait for audit; beyond this they are sealed unaudited (0 = unbounded).
    max_pending_audits: int = 64
    # Send SIGKILL to the frozen process tree after sealing an incident bundle.
    kill_on_breach: bool = False
    # File holding the HMAC key that signs incident manifests (None = hashes only).
    vault_key_file: Path | None = None
    # Skip mirroring a workspace larger than this many bytes (0 = no limit).
    max_mirror_bytes: int = 1 << 30

    def __post_init__(self) -> None:
        if self.audit_backend not in ("ollama", "openai"):
            raise ValueError(f"audit_backend must be ollama or openai, got {self.audit_backend!r}")
        if self.audit_backend == "openai" and not self.audit_url:
            raise ValueError("CASSANDRA_AUDIT_URL is required with the openai audit backend")
        if not 0.0 <= self.risk_threshold <= 1.0:
            raise ValueError(f"risk_threshold must be in, got {self.risk_threshold}")
        if not 1 <= self.breach_score <= 5:
            raise ValueError(f"breach_score must be in 1..5, got {self.breach_score}")
        if self.audit_timeout_s <= 0:
            raise ValueError(f"audit_timeout_s must be > 0, got {self.audit_timeout_s}")
        if self.audit_num_ctx < 512:
            raise ValueError(f"audit_num_ctx must be >= 512, got {self.audit_num_ctx}")
        if self.max_pending_audits < 0:
            raise ValueError(f"max_pending_audits must be >= 0, got {self.max_pending_audits}")
        if self.max_strikes < 0:
            raise ValueError(f"max_strikes must be >= 0, got {self.max_strikes}")
        if self.max_mirror_bytes < 0:
            raise ValueError(f"max_mirror_bytes must be >= 0, got {self.max_mirror_bytes}")

    @classmethod
    def from_env(cls) -> "Settings":
        """Build settings from CASSANDRA_* environment variables."""
        env = os.environ
        return cls(
            risk_threshold=float(env.get("CASSANDRA_RISK_THRESHOLD", RISK_THRESHOLD)),
            ollama_url=env.get("CASSANDRA_OLLAMA_URL", OLLAMA_URL),
            prometheus_model=env.get("CASSANDRA_AUDIT_MODEL", PROMETHEUS_MODEL),
            laya_model=env.get("CASSANDRA_LAYA_MODEL", LAYA_MODEL),
            audit_backend=env.get("CASSANDRA_AUDIT_BACKEND", "ollama").strip().lower(),
            audit_url=env.get("CASSANDRA_AUDIT_URL", ""),
            audit_api_key=_read_api_key(env),
            audit_allow_insecure=_parse_bool(env.get("CASSANDRA_AUDIT_ALLOW_INSECURE", ""), "CASSANDRA_AUDIT_ALLOW_INSECURE"),
            vault_dir=Path(env.get("CASSANDRA_VAULT_DIR", "quarantine_vault")),
            audit_timeout_s=float(env.get("CASSANDRA_AUDIT_TIMEOUT", 180.0)),
            audit_keep_alive=env.get("CASSANDRA_AUDIT_KEEP_ALIVE", "5m"),
            audit_num_ctx=int(env.get("CASSANDRA_AUDIT_NUM_CTX", 8192)),
            breach_score=int(env.get("CASSANDRA_BREACH_SCORE", 4)),
            max_strikes=int(env.get("CASSANDRA_MAX_STRIKES", 0)),
            max_pending_audits=int(env.get("CASSANDRA_MAX_PENDING_AUDITS", 64)),
            vault_key_file=Path(env["CASSANDRA_VAULT_KEY_FILE"])
            if env.get("CASSANDRA_VAULT_KEY_FILE")
            else None,
            max_mirror_bytes=int(env.get("CASSANDRA_MAX_MIRROR_BYTES", 1 << 30)),
            kill_on_breach=_parse_bool(
                env.get("CASSANDRA_KILL_ON_BREACH", ""), "CASSANDRA_KILL_ON_BREACH"
            ),
        )


def _read_api_key(env) -> str:
    """The audit API key, from CASSANDRA_AUDIT_API_KEY_FILE (preferred: not visible in the environment) or CASSANDRA_AUDIT_API_KEY."""
    path = env.get("CASSANDRA_AUDIT_API_KEY_FILE")
    if path:
        try:
            return Path(path).read_text().strip()
        except OSError as exc:
            raise ValueError(f"cannot read CASSANDRA_AUDIT_API_KEY_FILE {path}: {exc}") from exc
    return env.get("CASSANDRA_AUDIT_API_KEY", "").strip()


def load_vault_key(path: Path | None) -> bytes | None:
    """Read the manifest-signing key; raises ValueError if the file is unusable."""
    if path is None:
        return None
    try:
        key = Path(path).read_bytes().strip()
    except OSError as exc:
        raise ValueError(f"cannot read vault key file {path}: {exc}") from exc
    if len(key) < 16:
        raise ValueError(f"vault key in {path} is too short (need >= 16 bytes)")
    return key
