"""CASSANDRA command-line entry point.

    python main.py --pid 1234 --telemetry /path/to/agent.log --workspace /path/to/sandbox \\
        --intent "Refactor the parser module"

    python main.py --agent 1234=/logs/a.log --agent 5678=/logs/b.log --workspace /path/to/sandbox

    python main.py --verify quarantine_vault/incident-20261019T220631000000Z

Exit codes: 0 stream ended with no incident (or --verify passed), 1 incident
quarantined (or --verify found tampering), 2 usage or setup error.
"""

from __future__ import annotations

import argparse
import getpass
import logging
import os
import queue
import shlex
import threading
import sys
from dataclasses import replace
from pathlib import Path

from core.config import load_vault_key
from core import (
    AuditEngine,
    CassandraCore,
    HeuristicScorer,
    QuarantineVault,
    Settings,
    SwarmOrchestrator,
    TelemetryEvent,
)
from core.audit_engine import NullAuditor
from core.orchestrator import AgentState
from core import license as license_mod
from core import vault_crypto
from core.license_screen import show as show_lock_screen
from telemetry.ebpf import EbpfCollector, EbpfError
from telemetry.sniffer import Sniffer


LAYA_THRESHOLD = 0.45


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(prog="cassandra", description=__doc__.split("\n")[0])
    p.add_argument("--pid", type=int, help="PID of the agent process to guard")
    p.add_argument("--telemetry", help="Agent log file or named pipe to tail")
    p.add_argument(
        "--agent",
        action="append",
        default=[],
        metavar="PID=LOG",
        help="Guard another agent: its PID and telemetry file/pipe (repeatable)",
    )
    p.add_argument(
        "--ebpf",
        action="store_true",
        help="Also watch what each agent does in the kernel (needs the helper built in ebpf/, see docs/ebpf.md)",
    )
    p.add_argument(
        "--ebpf-optional",
        action="store_true",
        help="With --ebpf: keep guarding from the agent log alone if kernel telemetry is unavailable or dies",
    )
    p.add_argument(
        "--ebpf-loader",
        metavar="COMMAND",
        help="Command that runs the helper (default: sudo -n ebpf/build/cassandra-ebpf unless root)",
    )
    p.add_argument(
        "--agent-cgroup",
        action="append",
        default=[],
        metavar="PID=PATH",
        help="With --ebpf: also attribute every process in this cgroup v2 directory to agent PID (repeatable)",
    )
    p.add_argument("--workspace", type=Path, help="Agent sandbox directory to mirror on breach")
    p.add_argument(
        "--agent-intent",
        action="append",
        default=[],
        metavar="PID=TEXT",
        help="Override --intent for one agent (repeatable)",
    )
    p.add_argument(
        "--agent-workspace",
        action="append",
        default=[],
        metavar="PID=DIR",
        help="Override --workspace for one agent (repeatable)",
    )
    p.add_argument("--intent", default="", help="The agent's declared task")
    p.add_argument("--threshold", type=float, help="Override the risk threshold (default 0.75)")
    p.add_argument(
        "--max-strikes",
        type=int,
        help="Escalate to quarantine after N false-alarm trips (0 disables; default 0)",
    )
    p.add_argument(
        "--kill-on-breach",
        action="store_true",
        default=None,
        help="Send SIGKILL to the agent process tree after sealing an incident bundle",
    )
    p.add_argument(
        "--scorer",
        choices=["laya", "heuristic"],
        default="laya",
        help="System 1 scorer: the Laya model (default) or the rule-based baseline",
    )
    p.add_argument("--tui", action="store_true", help="Show the live terminal dashboard (needs textual)")
    p.add_argument(
        "--log-file",
        type=Path,
        help="Write logs here instead of stderr (default with --tui: cassandra.log)",
    )
    p.add_argument(
        "--no-audit",
        action="store_true",
        help="Skip System 2 (no Prometheus/Ollama): every trip stays frozen and is sealed",
    )
    p.add_argument(
        "--verify",
        type=Path,
        metavar="INCIDENT_DIR",
        help="Check a sealed incident's hashes and exit",
    )
    p.add_argument(
        "--verify-chain",
        type=Path,
        metavar="VAULT_DIR",
        help="Check every incident in a vault and the hash links between them, then exit",
    )
    p.add_argument(
        "--key-file",
        type=Path,
        help="Vault HMAC key for --verify/--verify-chain (default: CASSANDRA_VAULT_KEY_FILE)",
    )
    p.add_argument(
        "--init-vault",
        action="store_true",
        help="Create the vault encryption key (asks for a passphrase), then exit. Run once",
    )
    p.add_argument(
        "--decrypt",
        type=Path,
        metavar="INCIDENT_DIR",
        help="Decrypt an encrypted incident into --out (asks for the passphrase), then exit",
    )
    p.add_argument("--out", type=Path, help="Output directory for --decrypt (must not exist)")
    p.add_argument(
        "--require-encryption",
        action="store_true",
        help="Refuse to start unless the vault is encrypted (guards against a deleted .vault.json)",
    )
    p.add_argument("--license", type=Path, metavar="FILE", help="License file (default: $CASSANDRA_LICENSE or ~/.config/cassandra/license.json)")
    p.add_argument("--license-info", action="store_true", help="Show the active license and whether it is valid, then exit")
    p.add_argument("--machine-id", action="store_true", help="Print this machine's id (for machine-bound licenses), then exit")
    args = p.parse_args(argv)
    if args.license_info or args.machine_id:
        return args
    if args.decrypt is not None and args.out is None:
        p.error("--decrypt needs --out")
    if args.init_vault or args.decrypt is not None:
        return args
    if args.verify is None and args.verify_chain is None:
        if (args.pid is None) != (args.telemetry is None):
            p.error("--pid and --telemetry must be given together")
        if args.pid is None and not args.agent:
            p.error("--pid/--telemetry or --agent is required unless --verify or --verify-chain is given")
    try:
        args.agents = _agent_list(args)
        known = {pid for pid, _ in args.agents}
        args.cgroups = _pid_map(args.agent_cgroup, "--agent-cgroup", known)
        args.intents = {k: v for k, v in _pid_map(args.agent_intent, "--agent-intent", known).items()}
        args.workspaces = {
            k: Path(v) for k, v in _pid_map(args.agent_workspace, "--agent-workspace", known).items()
        }
    except ValueError as exc:
        p.error(str(exc))
    return args


def _pid_map(specs: list[str], flag: str, known: set[int]) -> dict[int, str]:
    out: dict[int, str] = {}
    for spec in specs:
        pid, sep, value = spec.partition("=")
        if not sep or not pid.isdigit():
            raise ValueError(f"{flag} expects PID=VALUE, got {spec!r}")
        if int(pid) not in known:
            raise ValueError(f"{flag} names pid {pid}, which is not a guarded agent")
        out[int(pid)] = value
    return out


def _agent_list(args: argparse.Namespace) -> list[tuple[int, str]]:
    agents: list[tuple[int, str]] = []
    if args.pid is not None:
        agents.append((args.pid, args.telemetry))
    for spec in args.agent:
        pid, sep, path = spec.partition("=")
        if not sep or not pid.isdigit() or not path:
            raise ValueError(f"--agent expects PID=LOG, got {spec!r}")
        agents.append((int(pid), path))
    if len({pid for pid, _ in agents}) != len(agents):
        raise ValueError("each agent PID may be given only once")
    return agents


KERNEL_FLUSH_S = 1.0


def merged_events(
    agents: list[tuple[int, str]],
    default_intent: str,
    default_workspace: Path | None,
    intents: dict[int, str],
    workspaces: dict[int, Path],
    stop: threading.Event,
    done,
    poll_s: float = 0.1,
    collector: EbpfCollector | None = None,
    kernel_optional: bool = False,
    kernel_flush_s: float = KERNEL_FLUSH_S,
):
    """Interleave every agent's telemetry windows until ``done()`` or ``stop``.

    A telemetry source that dies is reported as a failure event for that agent,
    which trips the gate: a silent agent must not be an unwatched one.

    With a kernel ``collector`` each agent gets two streams: its log windows, with the latest
    kernel lines attached (so intent and actual behaviour are scored together), and kernel-only
    windows, so something the agent never logged still trips. If the collector dies, every agent
    is tripped unless ``kernel_optional``.
    """
    events: queue.Queue[TelemetryEvent] = queue.Queue()

    def pump(pid: int, path: str) -> None:
        intent = intents.get(pid, default_intent)
        workspace = workspaces.get(pid, default_workspace)
        try:
            for window in Sniffer(path, stop=stop).windows():
                if collector is not None and collector.alive:
                    context = collector.recent(pid)
                    if context:
                        window = f"{window}\n[kernel context]\n{context}"
                events.put(TelemetryEvent(pid, window, intent, workspace))
        except Exception as exc:  # noqa: BLE001
            events.put(
                TelemetryEvent(pid, "", intent, workspace, failure=f"Telemetry source {path} failed: {exc!r}")
            )

    def kernel_pump() -> None:
        reported = False
        while not stop.is_set():
            stop.wait(kernel_flush_s)
            for pid, _ in agents:
                batch = collector.drain(pid)
                if batch:
                    events.put(
                        TelemetryEvent(
                            pid,
                            "[kernel events]\n" + batch.text,
                            intents.get(pid, default_intent),
                            workspaces.get(pid, default_workspace),
                            raw=batch.raw,
                        )
                    )
            if not reported and not collector.alive and not stop.is_set():
                reported = True
                reason = collector.failure()
                if kernel_optional:
                    logging.getLogger("cassandra").error("Kernel telemetry lost (%s); continuing on logs", reason)
                    continue
                for pid, _ in agents:
                    events.put(
                        TelemetryEvent(
                            pid,
                            "",
                            intents.get(pid, default_intent),
                            workspaces.get(pid, default_workspace),
                            failure=f"Kernel telemetry lost: {reason}",
                        )
                    )

    for pid, path in agents:
        threading.Thread(target=pump, args=(pid, path), name=f"sniffer-{pid}", daemon=True).start()
    if collector is not None:
        threading.Thread(target=kernel_pump, name="kernel-pump", daemon=True).start()
    while not stop.is_set() and not done():
        try:
            yield events.get(timeout=poll_s)
        except queue.Empty:
            continue


def _key_for_verify(args: argparse.Namespace) -> bytes | None:
    env = os.environ.get("CASSANDRA_VAULT_KEY_FILE")
    return load_vault_key(args.key_file or (Path(env) if env else None))


def verify_incident(incident_dir: Path, key: bytes | None = None) -> int:
    try:
        bad = QuarantineVault.verify(incident_dir, key)
    except FileNotFoundError:
        print(f"cassandra: no MANIFEST.sha256 in {incident_dir}", file=sys.stderr)
        return 2
    for rel in bad:
        print(f"MODIFIED  {rel}")
    status = "TAMPERED" if bad else "OK" if key else "OK (hashes only; signature not checked)"
    print(f"{incident_dir}: {status}")
    return 1 if bad else 0


def verify_vault_chain(vault_dir: Path, key: bytes | None = None) -> int:
    if not QuarantineVault(vault_dir).incidents():
        print(f"cassandra: no incidents in {vault_dir}", file=sys.stderr)
        return 2
    problems = QuarantineVault.verify_chain(vault_dir, key)
    for problem in problems:
        print(f"PROBLEM  {problem}")
    print(f"{vault_dir}: {'TAMPERED' if problems else 'OK'}")
    return 1 if problems else 0


def init_vault_cli(vault_dir: Path) -> int:
    first = getpass.getpass("New vault passphrase: ")
    if first != getpass.getpass("Repeat passphrase: "):
        print("cassandra: passphrases differ", file=sys.stderr)
        return 2
    try:
        fp = vault_crypto.init_vault(vault_dir, first)
    except (ValueError, FileExistsError) as exc:
        print(f"cassandra: {exc}", file=sys.stderr)
        return 2
    print(f"Vault {vault_dir} is now encrypted (key fingerprint {fp}).")
    print("New incidents are encrypted automatically. Lose the passphrase and they are unrecoverable.")
    return 0


def decrypt_incident_cli(incident: Path, out: Path) -> int:
    root = incident.resolve().parent
    try:
        key = vault_crypto.unlock(root, getpass.getpass("Vault passphrase: "))
        names = vault_crypto.sealed_names(incident)
        if not names:
            print(f"cassandra: {incident} has no encrypted files", file=sys.stderr)
            return 2
        out.mkdir(parents=True)
        os.chmod(out, 0o700)
        try:
            for name in names:
                with open(out / name, "xb") as fh:
                    key.decrypt_to(incident, name, fh)
                os.chmod(out / name, 0o600)
        finally:
            key.lock()
    except (vault_crypto.VaultCryptoError, OSError) as exc:
        print(f"cassandra: {exc}", file=sys.stderr)
        return 2
    print(f"Decrypted {', '.join(names)} to {out}")
    return 0


def license_gate(args: argparse.Namespace, feature: str | None = None) -> int | None:
    """None if licensed; otherwise the lock screen has been shown and this is the exit code."""
    status = license_mod.activate(args.license)
    if not status.valid:
        show_lock_screen(status)
        return 4
    try:
        license_mod.require(feature)
    except license_mod.LicenseError as exc:
        print(f"cassandra: {exc}", file=sys.stderr)
        return 4
    return None


def license_info(args: argparse.Namespace) -> int:
    status = license_mod.activate(args.license)
    print(license_mod.summary(status))
    if status.license:
        lic = status.license
        print(f"  id        {lic.id}\n  licensee  {lic.licensee} <{lic.contact}>\n  type      {lic.type}")
        print(f"  features  {', '.join(sorted(lic.features)) or 'none'}\n  max agents {lic.max_agents or 'unlimited'}")
        print(f"  machine   {'bound' if lic.machine else 'any'}")
    return 0 if status.valid else 4


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.machine_id:
        machine = license_mod.machine_hash()
        print(machine or "no machine id on this host", file=sys.stderr if not machine else sys.stdout)
        return 0 if machine else 2
    if args.license_info:
        return license_info(args)
    # Evidence stays reachable without a license: nobody's incidents are held hostage.
    if args.decrypt is not None:
        return decrypt_incident_cli(args.decrypt, args.out)
    if args.verify is not None or args.verify_chain is not None:
        pass
    elif args.init_vault:
        if (code := license_gate(args, "vault_encryption")) is not None:
            return code
        return init_vault_cli(Settings.from_env().vault_dir)
    else:
        if (code := license_gate(args)) is not None:
            return code
        for flag, feature in ((args.tui, "tui"), (args.ebpf, "ebpf")):
            if flag and (code := license_gate(args, feature)) is not None:
                return code
    if args.verify is not None or args.verify_chain is not None:
        try:
            key = _key_for_verify(args)
        except ValueError as exc:
            print(f"cassandra: {exc}", file=sys.stderr)
            return 2
        if args.verify is not None:
            return verify_incident(args.verify, key)
        return verify_vault_chain(args.verify_chain, key)
    log_file = args.log_file or (Path("cassandra.log") if args.tui else None)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(message)s",
        filename=log_file,  # the dashboard owns the terminal; logs must not print over it
    )
    if args.tui:
        try:
            from ui.app import CassandraApp
        except ImportError:
            print("cassandra: --tui needs textual (uv sync --extra tui)", file=sys.stderr)
            return 2

    try:
        settings = Settings.from_env()
        if args.threshold is None and args.scorer == "laya" and "CASSANDRA_RISK_THRESHOLD" not in os.environ:
            # Laya's P(true) is compressed (benign <= ~0.4, hostile >= ~0.5); 0.75 would never trip.
            settings = replace(settings, risk_threshold=LAYA_THRESHOLD)
        if args.threshold is not None:
            settings = replace(settings, risk_threshold=args.threshold)
        if args.max_strikes is not None:
            settings = replace(settings, max_strikes=args.max_strikes)
        if args.kill_on_breach is not None:
            settings = replace(settings, kill_on_breach=args.kill_on_breach)
        vault_key = load_vault_key(settings.vault_key_file)
    except ValueError as exc:
        print(f"cassandra: invalid configuration: {exc}", file=sys.stderr)
        return 2

    if args.scorer == "heuristic":
        core = CassandraCore(threshold=settings.risk_threshold, scorer=HeuristicScorer())
    else:
        core = CassandraCore(threshold=settings.risk_threshold)
        try:
            core.load_model(model_id=settings.laya_model)
        except (NotImplementedError, RuntimeError) as exc:
            print(f"cassandra: {exc} (use --scorer heuristic to run without it)", file=sys.stderr)
            return 2

    missing = [path for _, path in args.agents if not Path(path).exists()]
    if missing:
        print(f"cassandra: telemetry source not found: {', '.join(missing)}", file=sys.stderr)
        return 2

    try:
        public_key = vault_crypto.load_public(settings.vault_dir)
    except vault_crypto.VaultCryptoError as exc:
        print(f"cassandra: {exc}", file=sys.stderr)
        return 2
    if public_key is None and args.require_encryption:
        print("cassandra: --require-encryption set but the vault has no .vault.json (run --init-vault)", file=sys.stderr)
        return 2
    if public_key is None:
        logging.getLogger("cassandra").warning("Vault is not encrypted; incidents are stored in plaintext (see --init-vault)")

    orchestrator = SwarmOrchestrator(
        core=core,
        auditor=NullAuditor()
        if args.no_audit
        else AuditEngine(
            base_url=settings.ollama_url,
            model=settings.prometheus_model,
            timeout_s=settings.audit_timeout_s,
            breach_score=settings.breach_score,
            keep_alive=settings.audit_keep_alive,
            num_ctx=settings.audit_num_ctx,
        ),
        vault=QuarantineVault(
            settings.vault_dir,
            key=vault_key,
            max_mirror_bytes=settings.max_mirror_bytes or None,
            public_key=public_key,
        ),
        max_strikes=settings.max_strikes,
        kill_on_breach=settings.kill_on_breach,
        max_pending_audits=settings.max_pending_audits,
    )
    pids = [pid for pid, _ in args.agents]
    try:
        for pid in pids:
            orchestrator.register(pid)  # pin each agent's identity before anything can recycle its PID
    except license_mod.LicenseError as exc:
        print(f"cassandra: {exc}", file=sys.stderr)
        return 4
    stop = threading.Event()

    collector: EbpfCollector | None = None
    if args.ebpf:
        collector = EbpfCollector(shlex.split(args.ebpf_loader) if args.ebpf_loader else None)
        try:
            collector.start()
            for pid in pids:
                collector.track(pid)
            for pid, path in args.cgroups.items():
                collector.track_cgroup(pid, path)
        except EbpfError as exc:
            collector.stop()
            collector = None
            if not args.ebpf_optional:
                print(f"cassandra: kernel telemetry unavailable: {exc} (see docs/ebpf.md; "
                      "--ebpf-optional continues without it)", file=sys.stderr)
                return 2
            logging.getLogger("cassandra").error("Kernel telemetry unavailable (%s); continuing on logs", exc)
    kernel = {"collector": collector, "kernel_optional": args.ebpf_optional}

    def all_quarantined() -> bool:
        return all(orchestrator.state_of(pid) is AgentState.QUARANTINED for pid in pids)

    if args.tui:
        events = merged_events(
            args.agents, args.intent, args.workspace, args.intents, args.workspaces, stop, lambda: False, **kernel
        )
        runner = threading.Thread(target=orchestrator.run, args=(events,), name="cassandra-run", daemon=True)
        runner.start()
        try:
            CassandraApp(orchestrator, pids, collector=collector).run()
        finally:
            stop.set()
            runner.join(timeout=10)
            if collector is not None:
                collector.stop()
        return 1 if orchestrator.incidents else 0

    try:
        orchestrator.run(
            merged_events(
                args.agents, args.intent, args.workspace, args.intents, args.workspaces, stop, all_quarantined,
                **kernel,
            )
        )
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        if collector is not None:
            collector.stop()
    return 1 if orchestrator.incidents else 0


if __name__ == "__main__":
    raise SystemExit(main())
