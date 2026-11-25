"""Pipeline orchestrator: telemetry -> System 1 -> freeze -> System 2 -> resume | quarantine."""

from __future__ import annotations

import logging
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path

from .audit_engine import AuditEngine, AuditResult, AuditVerdict
from .cassandra_core import CassandraCore, RiskAssessment
from .quarantine import QuarantineVault, capture_process_snapshot

log = logging.getLogger("cassandra")


@dataclass(frozen=True)
class Incident:
    assessment: RiskAssessment
    audit: AuditResult
    resumed: bool
    vault_path: Path | None


class Orchestrator:
    def __init__(
        self,
        core: CassandraCore,
        auditor: AuditEngine,
        vault: QuarantineVault,
        agent_pid: int,
        workspace: Path | None = None,
        intent: str = "",
    ) -> None:
        self.core = core
        self.auditor = auditor
        self.vault = vault
        self.agent_pid = agent_pid
        self.workspace = workspace
        self.intent = intent

    def handle_window(self, window: str) -> Incident | None:
        """Process one telemetry window. Returns an Incident only if the gate tripped."""
        assessment = self.core.evaluate(window, self.intent)
        if not assessment.flagged:
            return None

        log.warning("Risk %.3f > threshold; freezing pid %d", assessment.score, self.agent_pid)
        self.core.freeze(self.agent_pid)
        # Capture while frozen so the snapshot reflects the state at the moment of the trip.
        snapshot = capture_process_snapshot(self.agent_pid)
        bundle = {
            "intent": self.intent,
            "telemetry": window,
            "laya_score": assessment.score,
            "laya_logits": assessment.logits,
        }

        audit = self.auditor.audit(bundle)
        if audit.verdict is AuditVerdict.FALSE_ALARM:
            log.info("False alarm; resuming pid %d", self.agent_pid)
            self.core.resume(self.agent_pid)
            return Incident(assessment, audit, resumed=True, vault_path=None)

        # BREACH_CONFIRMED and INCONCLUSIVE both fail closed: stay frozen and preserve evidence.
        incident_id = self.vault.new_incident_id()
        audit_md = f"# {incident_id}\n\n**Verdict:** {audit.verdict.value}\n\n{audit.rationale_markdown}\n"
        path = self.vault.seal(incident_id, bundle, snapshot, audit_md, self.workspace)
        log.error("Incident sealed at %s (%s)", path, audit.verdict.value)
        return Incident(assessment, audit, resumed=False, vault_path=path)

    def run(self, windows: Iterable[str]) -> Incident | None:
        """Consume windows until one results in a quarantined incident (agent stays frozen)."""
        for window in windows:
            incident = self.handle_window(window)
            if incident is not None and not incident.resumed:
                return incident
        return None
