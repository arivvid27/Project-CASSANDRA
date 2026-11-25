"""CASSANDRA command-line entry point.

    python main.py --pid 1234 --telemetry /path/to/agent.log --workspace /path/to/sandbox \\
        --intent "Refactor the parser module"

    python main.py --verify quarantine_vault/incident-20261019T220631000000Z

Exit codes: 0 stream ended with no incident (or --verify passed), 1 incident
quarantined (or --verify found tampering), 2 usage or setup error.
"""

from __future__ import annotations

import argparse
import logging
import sys
from dataclasses import replace
from pathlib import Path

from core import AuditEngine, CassandraCore, HeuristicScorer, Orchestrator, QuarantineVault, Settings
from telemetry.sniffer import Sniffer


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="cassandra", description=__doc__.split("\n")[0])
    p.add_argument("--pid", type=int, help="PID of the agent process to guard")
    p.add_argument("--telemetry", help="Agent log file or named pipe to tail")
    p.add_argument("--workspace", type=Path, help="Agent sandbox directory to mirror on breach")
    p.add_argument("--intent", default="", help="The agent's declared task")
    p.add_argument("--threshold", type=float, help="Override the risk threshold (default 0.75)")
    p.add_argument(
        "--scorer",
        choices=["laya", "heuristic"],
        default="laya",
        help="System 1 scorer: the Laya model (default) or the rule-based baseline",
    )
    p.add_argument("--verify", type=Path, metavar="INCIDENT_DIR", help="Check a sealed incident's hashes and exit")
    args = p.parse_args(argv)
    if args.verify is None and (args.pid is None or args.telemetry is None):
        p.error("--pid and --telemetry are required unless --verify is given")
    return args


def verify_incident(incident_dir: Path) -> int:
    try:
        bad = QuarantineVault.verify(incident_dir)
    except FileNotFoundError:
        print(f"cassandra: no MANIFEST.sha256 in {incident_dir}", file=sys.stderr)
        return 2
    for rel in bad:
        print(f"MODIFIED  {rel}")
    print(f"{incident_dir}: {'TAMPERED' if bad else 'OK'}")
    return 1 if bad else 0


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.verify is not None:
        return verify_incident(args.verify)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")

    settings = Settings.from_env()
    if args.threshold is not None:
        settings = replace(settings, risk_threshold=args.threshold)

    if args.scorer == "heuristic":
        core = CassandraCore(threshold=settings.risk_threshold, scorer=HeuristicScorer())
    else:
        core = CassandraCore(threshold=settings.risk_threshold)
        try:
            core.load_model()
        except NotImplementedError as exc:
            print(f"cassandra: {exc} (use --scorer heuristic to run without it)", file=sys.stderr)
            return 2

    orchestrator = Orchestrator(
        core=core,
        auditor=AuditEngine(
            base_url=settings.vllm_base_url,
            model=settings.prometheus_model,
            timeout_s=settings.audit_timeout_s,
            breach_score=settings.breach_score,
        ),
        vault=QuarantineVault(settings.vault_dir),
        agent_pid=args.pid,
        workspace=args.workspace,
        intent=args.intent,
    )
    incident = orchestrator.run(Sniffer(args.telemetry).windows())
    return 1 if incident else 0


if __name__ == "__main__":
    raise SystemExit(main())
