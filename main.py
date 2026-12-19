"""CASSANDRA command-line entry point.

    python main.py --pid 1234 --telemetry /path/to/agent.log --workspace /path/to/sandbox \\
        --intent "Refactor the parser module"

    python main.py --agent 1234=/logs/a.log --agent 5678=/logs/b.log --workspace /path/to/sandbox

    python main.py --verify quarantine_vault/incident-20261019T220631000000Z

    python main.py --auto-discover --match-cmd 'my-agent' --ebpf --export stdout     # daemon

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
import signal
import threading
import time
import sys
from dataclasses import replace
from pathlib import Path

from core.config import _parse_bool, load_vault_key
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
from core import privs, vault_crypto
from core.discovery import Discovery, Gone, Target
from core.export import ExportError, Exporter, split_specs
from core import sdnotify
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
    p.add_argument(
        "--auto-discover",
        "--watch",
        dest="auto_discover",
        action="store_true",
        help="Daemon mode: find and guard agents by --match-cmd / --watch-cgroup instead of a fixed --pid "
        "(needs --ebpf or --agent-log-template; runs until SIGTERM)",
    )
    p.add_argument(
        "--match-cmd",
        action="append",
        default=None,
        metavar="REGEX",
        help="Guard processes whose full command line matches (repeatable; env CASSANDRA_MATCH_CMD, one per line)",
    )
    p.add_argument(
        "--watch-cgroup",
        action="append",
        default=None,
        metavar="PREFIX",
        help="Guard processes in cgroups starting with this path, one agent per cgroup (repeatable; env CASSANDRA_WATCH_CGROUP)",
    )
    p.add_argument(
        "--exclude-cmd",
        action="append",
        default=None,
        metavar="REGEX",
        help="Never guard processes whose command line matches (repeatable; env CASSANDRA_EXCLUDE_CMD, one per line)",
    )
    p.add_argument("--scan-interval", type=float, default=2.0, metavar="SECONDS", help="Daemon mode: how often to look for new agents (default 2)")
    p.add_argument(
        "--agent-log-template",
        metavar="PATH",
        help="Daemon mode: also tail this log for each discovered agent; {pid} is replaced (e.g. /var/log/agents/{pid}.log)",
    )
    p.add_argument(
        "--export",
        action="append",
        default=None,
        metavar="SINK",
        help="Emit JSON events to a sink (repeatable; env CASSANDRA_EXPORT): stdout, file=PATH, syslog[=TARGET], "
        "webhook=URL, metrics=HOST:PORT",
    )
    p.add_argument(
        "--healthcheck",
        nargs="?",
        const="",
        metavar="HOST:PORT",
        help="Probe a running daemon's metrics endpoint (/healthz) and exit 0 if healthy (Docker/Kubernetes probes)",
    )
    p.add_argument("--license", type=Path, metavar="FILE", help="License file (default: $CASSANDRA_LICENSE or ~/.config/cassandra/license.json)")
    p.add_argument("--license-info", action="store_true", help="Show the active license and whether it is valid, then exit")
    p.add_argument("--machine-id", action="store_true", help="Print this machine's id (for machine-bound licenses), then exit")
    args = p.parse_args(argv)
    if args.license_info or args.machine_id or args.healthcheck is not None:
        return args
    # Environment equivalents for services and containers (a flag, when given, always wins).
    env_scorer = os.environ.get("CASSANDRA_SCORER")
    if env_scorer and "--scorer" not in (argv if argv is not None else sys.argv):
        if env_scorer not in ("laya", "heuristic"):
            p.error(f"CASSANDRA_SCORER must be laya or heuristic, got {env_scorer!r}")
        args.scorer = env_scorer
    for attr, name in (("no_audit", "CASSANDRA_NO_AUDIT"), ("require_encryption", "CASSANDRA_REQUIRE_ENCRYPTION"),
                       ("ebpf_optional", "CASSANDRA_EBPF_OPTIONAL"), ("ebpf", "CASSANDRA_EBPF")):
        try:
            if os.environ.get(name) and _parse_bool(os.environ[name], name):
                setattr(args, attr, True)
        except ValueError as exc:
            p.error(str(exc))
    if args.decrypt is not None and args.out is None:
        p.error("--decrypt needs --out")
    if args.init_vault or args.decrypt is not None:
        return args
    args.match_cmd = args.match_cmd or _env_list("CASSANDRA_MATCH_CMD", "\n")
    args.watch_cgroup = args.watch_cgroup or _env_list("CASSANDRA_WATCH_CGROUP", None)
    args.exclude_cmd = args.exclude_cmd or _env_list("CASSANDRA_EXCLUDE_CMD", "\n")
    args.export = args.export or split_specs(os.environ.get("CASSANDRA_EXPORT", ""))
    if args.verify is None and args.verify_chain is None:
        if args.auto_discover:
            if not (args.match_cmd or args.watch_cgroup):
                p.error("--auto-discover needs --match-cmd and/or --watch-cgroup")
            if not (args.ebpf or args.agent_log_template):
                p.error("--auto-discover needs --ebpf or --agent-log-template (nothing would be watched)")
            if args.tui:
                p.error("--auto-discover is headless; use --export or the logs (no --tui)")
            if args.scan_interval <= 0:
                p.error("--scan-interval must be > 0")
            if args.agent_log_template and "{pid}" not in args.agent_log_template:
                p.error("--agent-log-template must contain {pid}")
        if (args.pid is None) != (args.telemetry is None):
            p.error("--pid and --telemetry must be given together")
        if args.pid is None and not args.agent and not args.auto_discover:
            p.error("--pid/--telemetry, --agent or --auto-discover is required unless --verify or --verify-chain is given")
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


def _env_list(name: str, sep: str | None) -> list[str]:
    raw = os.environ.get(name, "")
    return [x.strip() for x in (raw.split(sep) if sep else raw.replace(",", " ").split()) if x.strip()]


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
    discover=None,
):
    """Interleave every agent's telemetry windows until ``done()`` or ``stop``.

    A telemetry source that dies is reported as a failure event for that agent,
    which trips the gate: a silent agent must not be an unwatched one.

    With a kernel ``collector`` each agent gets two streams: its log windows, with the latest
    kernel lines attached (so intent and actual behaviour are scored together), and kernel-only
    windows, so something the agent never logged still trips. If the collector dies, every agent
    is tripped unless ``kernel_optional``.

    ``discover`` makes the agent set dynamic (daemon mode): an object with ``scan()`` returning
    ``(new, gone)`` where each new item is ``(pid, log_path_or_None)`` already registered, and each
    gone item a pid. It is polled by its own thread; new agents get their pumps, gone ones lose them.
    """
    events: queue.Queue[TelemetryEvent] = queue.Queue()
    live: dict[int, str | None] = {pid: path for pid, path in agents}
    live_lock = threading.Lock()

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
            with live_lock:
                pids = list(live)
            for pid in pids:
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
                with live_lock:
                    pids = list(live)
                for pid in pids:
                    events.put(
                        TelemetryEvent(
                            pid,
                            "",
                            intents.get(pid, default_intent),
                            workspaces.get(pid, default_workspace),
                            failure=f"Kernel telemetry lost: {reason}",
                        )
                    )

    def discovery_pump() -> None:
        while not stop.is_set():
            try:
                new, gone = discover.scan()
            except Exception:  # noqa: BLE001 - a failed scan must not end the daemon
                logging.getLogger("cassandra").exception("agent discovery failed")
                new, gone = [], []
            for pid in gone:
                with live_lock:
                    live.pop(pid, None)
            for pid, path in new:
                with live_lock:
                    live[pid] = path
                if path:
                    threading.Thread(target=pump, args=(pid, path), name=f"sniffer-{pid}", daemon=True).start()
            stop.wait(discover.interval)

    for pid, path in agents:
        threading.Thread(target=pump, args=(pid, path), name=f"sniffer-{pid}", daemon=True).start()
    if collector is not None:
        threading.Thread(target=kernel_pump, name="kernel-pump", daemon=True).start()
    if discover is not None:
        threading.Thread(target=discovery_pump, name="discovery", daemon=True).start()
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
    if args.healthcheck is not None:  # free: a probe must work even while the license is being sorted out
        from core.export import healthcheck

        return 0 if healthcheck(args.healthcheck or None) else 1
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
            from ui.app import CassandraApp  # noqa: F401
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

    state: dict = {"collector": None}

    def healthy() -> bool:
        c = state["collector"]
        return c is None or c.alive or args.ebpf_optional

    try:
        exporter = Exporter(args.export, healthy=healthy)
    except (ExportError, OSError) as exc:
        print(f"cassandra: cannot set up --export: {exc}", file=sys.stderr)
        return 2

    # The kernel helper starts first, before any other thread exists: the supervisor then gives up
    # CAP_BPF/CAP_PERFMON (capabilities are per thread) and keeps what it needs to freeze agents.
    collector: EbpfCollector | None = None
    if args.ebpf:
        collector = EbpfCollector(
            shlex.split(args.ebpf_loader) if args.ebpf_loader else None,
            on_spawn=lambda _proc: privs.drop_helper_caps(),
        )
        try:
            collector.start()
        except EbpfError as exc:
            collector.stop()
            collector = None
            if not args.ebpf_optional:
                print(f"cassandra: kernel telemetry unavailable: {exc} (see docs/ebpf.md; "
                      "--ebpf-optional continues without it)", file=sys.stderr)
                exporter.close()
                return 2
            logging.getLogger("cassandra").error("Kernel telemetry unavailable (%s); continuing on logs", exc)
    state["collector"] = collector
    try:
        return run_guard(args, settings, vault_key, collector, exporter)
    finally:
        if collector is not None:
            collector.stop()
        exporter.close()


class Finder:
    """Daemon-mode glue: scans for agents, registers them with the orchestrator and the kernel helper."""

    def __init__(self, args, discovery, orchestrator, collector, exporter, intents, workspaces) -> None:
        self.interval = args.scan_interval
        self.args, self.discovery, self.orchestrator = args, discovery, orchestrator
        self.collector, self.exporter, self.intents = collector, exporter, intents
        self.log = logging.getLogger("cassandra")

    def scan(self):
        found: list[tuple[int, str | None]] = []
        new, gone = self.discovery.scan()
        for g in gone:
            self.drop(g)
        for t in new:
            self.adopt(t, found)
        return found, [g.pid for g in gone]

    def drop(self, g: Gone) -> None:
        if self.collector is not None:
            self.collector.untrack(g.pid)
        retired = self.orchestrator.retire(g.pid)
        self.intents.pop(g.pid, None)
        self.exporter.emit("agent_gone", pid=g.pid, unit=g.unit, retired=retired)
        self.log.info("agent pid %d (%s) exited", g.pid, g.unit)

    def adopt(self, t: Target, found: list) -> None:
        try:
            self.orchestrator.register(t.pid)
        except license_mod.LicenseError as exc:
            self.log.error("NOT GUARDING pid %d (%s): %s", t.pid, t.label, exc)
            self.exporter.emit("agent_unguarded", pid=t.pid, unit=t.unit, cmd=t.label, reason=str(exc))
            return
        self.intents[t.pid] = self.args.intent or f"auto-discovered agent: {t.label}"
        if self.collector is not None:
            self.collector.track(t.pid)
            if t.cgroup_dir:
                self.collector.track_cgroup(t.pid, t.cgroup_dir)
        template = self.args.agent_log_template
        path = template.format(pid=t.pid) if template else None
        if path and not Path(path).exists():
            path = None
        self.exporter.emit("agent_guarded", pid=t.pid, unit=t.unit, by=t.by, cmd=t.label, cgroup=t.cgroup, log=path)
        self.log.info("guarding pid %d (%s) matched by %s", t.pid, t.label, t.by)
        found.append((t.pid, path))


class Monitor:
    """Watches the guard itself: license validity, kernel-helper health, and the numbers behind /metrics."""

    def __init__(self, orchestrator, collector, exporter) -> None:
        self.orchestrator, self.collector, self.exporter = orchestrator, collector, exporter
        self.log = logging.getLogger("cassandra")
        self._license_alerted = False
        self._kernel_alerted = False

    def tick(self) -> None:
        status = license_mod.current()
        if not status.valid and not self._license_alerted:
            self._license_alerted = True
            self.log.error("LICENSE INVALID (%s): guarding continues for this run; new agents are refused", status.reason)
            self.exporter.emit("license_invalid", reason=status.reason)
        if self.collector is not None and not self.collector.alive and not self._kernel_alerted:
            self._kernel_alerted = True
            self.exporter.emit("kernel_lost", reason=self.collector.failure())
        agents = self.orchestrator.snapshot()
        gauges = self.exporter.metrics.gauges
        gauges["cassandra_agents_guarded"] = len(agents)
        gauges["cassandra_agents_frozen"] = sum(a.state is AgentState.FROZEN for a in agents)
        gauges["cassandra_agents_quarantined"] = sum(a.state is AgentState.QUARANTINED for a in agents)
        gauges["cassandra_incidents_total"] = len(self.orchestrator.incidents)
        if self.collector is not None:
            gauges["cassandra_kernel_up"] = 1 if self.collector.alive else 0
            for key, value in self.collector.stats().items():
                gauges[f"cassandra_kernel_{key}"] = value

    def run(self, stop: threading.Event, interval: float = 2.0) -> None:
        while not stop.wait(interval):
            try:
                self.tick()
            except Exception:  # noqa: BLE001 - monitoring must never take the guard down
                self.log.exception("monitor tick failed")


def run_guard(args, settings, vault_key, collector, exporter) -> int:
    log = logging.getLogger("cassandra")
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
        log.warning("Vault is not encrypted; incidents are stored in plaintext (see --init-vault)")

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
        on_event=exporter.emit,
    )
    pids = [pid for pid, _ in args.agents]
    try:
        for pid in pids:
            orchestrator.register(pid)  # pin each agent's identity before anything can recycle its PID
    except license_mod.LicenseError as exc:
        print(f"cassandra: {exc}", file=sys.stderr)
        return 4
    stop = threading.Event()

    if collector is not None:
        for pid in pids:
            collector.track(pid)
        for pid, path in args.cgroups.items():
            collector.track_cgroup(pid, path)
    kernel = {"collector": collector, "kernel_optional": args.ebpf_optional}

    def all_quarantined() -> bool:
        return all(orchestrator.state_of(pid) is AgentState.QUARANTINED for pid in pids)

    monitor = Monitor(orchestrator, collector, exporter)
    monitor.tick()
    threading.Thread(target=monitor.run, args=(stop,), name="monitor", daemon=True).start()

    intents, workspaces = dict(args.intents), dict(args.workspaces)
    discover = None
    if args.auto_discover:
        try:
            discovery = Discovery(
                args.match_cmd or [], args.watch_cgroup or [], args.exclude_cmd or [],
                skip_pids=lambda: {collector.helper_pid} if collector is not None and collector.helper_pid else set(),
            )
        except ValueError as exc:
            print(f"cassandra: {exc}", file=sys.stderr)
            return 2
        discover = Finder(args, discovery, orchestrator, collector, exporter, intents, workspaces)

    if args.tui:
        from ui.app import CassandraApp

        events = merged_events(
            args.agents, args.intent, args.workspace, intents, workspaces, stop, lambda: False, **kernel
        )
        runner = threading.Thread(target=orchestrator.run, args=(events,), name="cassandra-run", daemon=True)
        runner.start()
        try:
            CassandraApp(orchestrator, pids, collector=collector).run()
        finally:
            stop.set()
            runner.join(timeout=10)
        return 1 if orchestrator.incidents else 0

    daemon = args.auto_discover
    if daemon or args.export:
        _install_signal_handlers(stop, exporter)
    exporter.emit(
        "daemon_start", mode="daemon" if daemon else "static", pid=os.getpid(), agents=pids,
        match_cmd=args.match_cmd, watch_cgroup=args.watch_cgroup, kernel=bool(collector and collector.alive),
        capabilities={"supervisor": privs.describe(), "helper": collector.helper_caps() if collector else {}},
    )
    if collector is not None:
        log.info("capabilities: supervisor %s, helper %s", privs.describe()["effective"], collector.helper_caps().get("effective"))
    sdnotify.notify("READY=1\nSTATUS=guarding")
    watchdog = sdnotify.watchdog_interval()
    if watchdog:
        def ping() -> None:
            while not stop.wait(watchdog):
                if (collector is None or collector.alive or args.ebpf_optional):
                    sdnotify.notify("WATCHDOG=1")
        threading.Thread(target=ping, name="watchdog", daemon=True).start()

    try:
        orchestrator.run(
            merged_events(
                args.agents, args.intent, args.workspace, intents, workspaces, stop,
                (lambda: False) if daemon else all_quarantined, discover=discover, **kernel,
            )
        )
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        sdnotify.notify("STOPPING=1")
        exporter.emit("daemon_stop", incidents=len(orchestrator.incidents))
    if daemon:
        return 0  # a daemon that sealed incidents is still healthy; incidents are in the vault and the events
    return 1 if orchestrator.incidents else 0


def _install_signal_handlers(stop: threading.Event, exporter: Exporter) -> None:
    if threading.current_thread() is not threading.main_thread():
        return
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, lambda *_: exporter.reopen())


if __name__ == "__main__":
    raise SystemExit(main())
