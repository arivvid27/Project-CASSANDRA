"""Runtime settings for Project CASSANDRA."""

from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

RISK_THRESHOLD = 0.75
VLLM_BASE_URL = "http://localhost:8000/v1"
PROMETHEUS_MODEL = "prometheus-eval/prometheus-7b-v2"


@dataclass(frozen=True)
class Settings:
    risk_threshold: float = RISK_THRESHOLD
    vllm_base_url: str = VLLM_BASE_URL
    prometheus_model: str = PROMETHEUS_MODEL
    vault_dir: Path = Path("quarantine_vault")
    audit_timeout_s: float = 120.0
    # Prometheus scores 1-5; at or above this the audit confirms a breach.
    breach_score: int = 4

    @classmethod
    def from_env(cls) -> "Settings":
        """Build settings from CASSANDRA_* environment variables."""
        env = os.environ
        return cls(
            risk_threshold=float(env.get("CASSANDRA_RISK_THRESHOLD", RISK_THRESHOLD)),
            vllm_base_url=env.get("CASSANDRA_VLLM_URL", VLLM_BASE_URL),
            prometheus_model=env.get("CASSANDRA_AUDIT_MODEL", PROMETHEUS_MODEL),
            vault_dir=Path(env.get("CASSANDRA_VAULT_DIR", "quarantine_vault")),
            audit_timeout_s=float(env.get("CASSANDRA_AUDIT_TIMEOUT", 120.0)),
            breach_score=int(env.get("CASSANDRA_BREACH_SCORE", 4)),
        )
