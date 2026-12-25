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
import ipaddress
import getpass
import logging
import os
import queue
import re
import shlex
import shutil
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
from core.audit_engine import NullAuditor, make_auditor
from core.orchestrator import AgentState
from core import license as license_mod
from core import privs, vault_crypto
from core.discovery import Discovery, Gone, Target
from core.export import ExportError, Exporter, split_specs
from core import sdnotify
from core.license_screen import show as show_lock_screen
from core import hold as hold_mod
from core import policy as policy_mod
from core.snapshot import BACKENDS as SNAPSHOT_BACKENDS, SnapshotError, SnapshotManager, rollback as rollback_incident
from core.swarm import CollusionGraph
from telemetry.ebpf import EbpfCollector, EbpfError
from telemetry.sniffer import Sniffer
from telemetry.sources import SOURCES, make_collector, tetragon_running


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
        "--no-payload-inspection",
        action="store_true",
        help="With --ebpf: do not read DNS names and TLS SNI out of write()/send() payloads",
    )
    p.add_argument(
        "--ebpf-enforce",
        action="store_true",
        help="With --ebpf: refuse deny-listed files and programs inside the kernel (EACCES) and SIGSTOP the "
        "process before the call returns, then freeze and audit as usual. Default list: SSH/cloud/GPG credentials "
        "of the current user, /etc/shadow, /etc/sudoers. Needs the hard layer (see docs/ebpf.md)",
    )
    p.add_argument(
        "--ebpf-rate",
        type=int,
        default=None,
        metavar="N",
        help="With --ebpf: bulk events (read-only opens, payload and TLS events) one agent may emit per second "
        "before the kernel counts and drops the rest, so a noisy agent cannot starve the others "
        "(default 20000; 0 = unlimited). Execs, connects, writes, privilege changes and deny-list hits are never limited",
    )
    p.add_argument(
        "--ebpf-loss-threshold",
        type=int,
        default=1,
        metavar="N",
        help="With --ebpf-on-loss trip: freeze an agent once N of its events were lost to a full ring buffer within 10 "
        "seconds (default 1: any loss). Raise it on hosts where the guard can be overloaded by design, such as a "
        "training cluster; losses below it are still counted and exported",
    )
    p.add_argument(
        "--ebpf-node",
        type=int,
        nargs="?",
        const=5000,
        default=None,
        metavar="N",
        help="With --ebpf: node-wide mode. Also report security-relevant events of every process on the host, not just "
        "guarded agents (every exec, privilege changes, injection, namespace, module and mount calls, connects), at most N a "
        "second (default 5000 when given without a number). Observe only: nothing is ever refused or stopped for a "
        "process that is not a guarded agent. With --auto-discover, an exec matching --match-cmd is picked up at once "
        "instead of at the next scan",
    )
    p.add_argument(
        "--ebpf-on-loss",
        choices=["trip", "warn"],
        default="trip",
        help="With --ebpf: what to do when an agent's events were lost because the ring buffer was full: "
        "trip (default: freeze and audit it, since a lost event may have been the one that mattered) or warn",
    )
    p.add_argument(
        "--ebpf-deny-net",
        action="append",
        default=[],
        metavar="CIDR",
        help="With --ebpf: a destination guarded agents may not connect or send to (address or CIDR). Reported "
        "always, refused with --ebpf-enforce (repeatable)",
    )
    p.add_argument(
        "--ebpf-allow-net",
        action="append",
        default=[],
        metavar="CIDR",
        help="With --ebpf: allow this destination and treat every other one as denied (loopback and unix sockets "
        "stay allowed; include your DNS resolver). Refused with --ebpf-enforce (repeatable)",
    )
    p.add_argument(
        "--ebpf-persist",
        action="store_true",
        help="With --ebpf: keep the probes, process tracking and deny rules in the kernel after CASSANDRA exits or "
        "is killed (needs the helper running as root)",
    )
    p.add_argument(
        "--mode",
        choices=["auto", "standalone", "companion"],
        default="auto",
        help="How --ebpf relates to Tetragon. standalone: CASSANDRA's own helper does the sensing and loads "
        "--policy files itself. companion: the helper still guards (deny rules, process family, freezing) and "
        "Tetragon's events and policies are read alongside it; Tetragon owns the policy language, so --policy is "
        "refused. auto (default): companion if a Tetragon agent is running and its stream is reachable, else "
        "standalone",
    )
    p.add_argument(
        "--policy",
        action="append",
        default=[],
        metavar="PATH",
        help="With --ebpf: load Tetragon TracingPolicy files (YAML or JSON) or every one in a directory. Each policy "
        "is its own set of kernel sensors; see docs/policies.md for what is supported (repeatable)",
    )
    p.add_argument(
        "--policy-nodewide",
        action="store_true",
        help="Apply --policy to every process on the host instead of only the guarded agents",
    )
    p.add_argument(
        "--policy-reload",
        type=float,
        default=0.0,
        metavar="SECONDS",
        help="Look for added, changed and removed policy files this often and apply the difference (0 = never)",
    )
    p.add_argument(
        "--policy-check",
        nargs="+",
        metavar="PATH",
        help="Check that TracingPolicy files are accepted (no root, no kernel), print what is not, then exit",
    )
    p.add_argument(
        "--ebpf-network",
        action="store_true",
        help="With --ebpf: report each guarded agent's TCP connections with their addresses and byte counts "
        "(loads policies/network.yaml)",
    )
    p.add_argument(
        "--ebpf-release",
        action="store_true",
        help="Remove the probes left behind by --ebpf-persist, then exit",
    )
    p.add_argument(
        "--ebpf-deny",
        action="append",
        default=[],
        metavar="[open|exec|both:]PATH",
        help="With --ebpf: add a resolved-path prefix to the kernel deny list (end directories with '/'; kind "
        "open, exec, write or both; default open). open and write rules also refuse delete, rename, link and "
        "truncate. Reported always, refused with --ebpf-enforce (repeatable)",
    )
    p.add_argument(
        "--tls-lib",
        action="append",
        default=[],
        metavar="PATH",
        help="With --ebpf: also watch SSL_read/SSL_write in this library or binary, for TLS taint tracking "
        "(the system libssl is found automatically; use for Node, or any statically linked OpenSSL) (repeatable)",
    )
    p.add_argument(
        "--agent-cgroup",
        action="append",
        default=[],
        metavar="PID=PATH",
        help="With --ebpf: also attribute every process in this cgroup v2 directory to agent PID (repeatable)",
    )
    p.add_argument(
        "--source",
        choices=SOURCES,
        help="Kernel sensor to read: the built-in eBPF helper (same as --ebpf), or an existing Tetragon / Falco "
        "deployment (see docs/integrations.md)",
    )
    p.add_argument("--source-file", metavar="PATH", help="With --source tetragon/falco: follow this JSON output file or pipe")
    p.add_argument("--source-command", metavar="COMMAND", help="With --source tetragon/falco: run this command and read its JSON lines")
    p.add_argument(
        "--hold",
        action="store_true",
        help="Start the agent (the command after --) under a seccomp filter that parks risky syscalls (shell/network-tool "
        "exec, external connect, credential opens) in the kernel until System 1 has scored them (see docs/enforcement.md)",
    )
    p.add_argument(
        "--hold-syscalls",
        default="execve,execveat,connect",
        metavar="LIST",
        help="With --hold: syscalls to park (default execve,execveat,connect; add 'open' for credential file opens: "
        "every open then costs a round trip)",
    )
    p.add_argument("--hold-timeout-ms", type=float, default=250.0, metavar="MS", help="With --hold: longest a parked call waits for System 1 (default 250)")
    p.add_argument("--hold-allow-on-timeout", action="store_true", help="With --hold: let a call through when scoring times out (default: refuse it)")
    p.add_argument("command", nargs=argparse.REMAINDER, help="With --hold: the agent's command line (after --)")
    p.add_argument(
        "--no-collusion",
        action="store_true",
        help="Do not correlate agents with each other (shared files, local sockets, synchronized egress)",
    )
    p.add_argument(
        "--swarm-shared",
        action="append",
        default=[],
        metavar="DIR",
        help="A directory agents legitimately share (a common checkout); files there are not collusion (repeatable)",
    )
    p.add_argument(
        "--swarm-freeze",
        choices=["involved", "all"],
        default="involved",
        help="When collusion is found: freeze just the agents involved (default) or every guarded agent",
    )
    p.add_argument("--swarm-min-hosts", type=int, default=3, metavar="N", help="Agents reaching one host at once that count as collusion (default 3)")
    p.add_argument(
        "--export-policy",
        choices=["tetragon", "falco"],
        help="Profiling mode: if the run ends clean, write what the agents did as a Tetragon TracingPolicy / Falco rules (needs kernel telemetry)",
    )
    p.add_argument("--policy-out", type=Path, metavar="FILE", help="Where --export-policy writes (default: cassandra-<kind>-policy.yaml)")
    p.add_argument("--policy-name", default="agent", help="Name for the generated policy")
    p.add_argument("--policy-enforce", action="store_true", help="Tetragon: signal the process on violation (default audits only); needs --policy-scope")
    p.add_argument("--policy-signal", choices=["SIGSTOP", "SIGKILL"], default="SIGSTOP",
                   help="With --policy-enforce: the signal Tetragon sends in the kernel (SIGSTOP keeps the process's memory for forensics)")
    p.add_argument("--policy-override", action="store_true",
                   help="With --policy-enforce: also make the hooked call fail with EPERM (needs CONFIG_BPF_KPROBE_OVERRIDE)")
    p.add_argument(
        "--policy-scope",
        action="append",
        default=[],
        metavar="KEY=VALUE",
        help="Tetragon: pod label the policy applies to (repeatable). Falco: with one value and no '=', a Falco condition",
    )
    p.add_argument(
        "--snapshot-workspace",
        choices=["off", *SNAPSHOT_BACKENDS],
        default="off",
        help="Keep clean checkpoints of the workspace so a breach can be undone with --rollback (needs --workspace)",
    )
    p.add_argument("--snapshot-interval", type=float, default=60.0, metavar="SECONDS", help="Minimum time between checkpoints (default 60)")
    p.add_argument("--rollback", metavar="INCIDENT", help="Restore the workspace to its state before INCIDENT's trip, then exit")
    p.add_argument("--dry-run", action="store_true", help="With --rollback: show what would change, change nothing")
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
                       ("ebpf_optional", "CASSANDRA_EBPF_OPTIONAL"), ("ebpf", "CASSANDRA_EBPF"),
                       ("ebpf_enforce", "CASSANDRA_EBPF_ENFORCE")):
        try:
            if os.environ.get(name) and _parse_bool(os.environ[name], name):
                setattr(args, attr, True)
        except ValueError as exc:
            p.error(str(exc))
    if args.decrypt is not None and args.out is None:
        p.error("--decrypt needs --out")
    if args.rollback is not None:
        return args
    if args.init_vault or args.decrypt is not None:
        return args
    args.command = args.command[1:] if args.command[:1] == ["--"] else args.command
    if args.hold:
        if not args.command:
            p.error("--hold needs the agent command after --  (e.g. cassandra --hold --workspace . -- python agent.py)")
        if args.pid is not None or args.agent or args.auto_discover:
            p.error("--hold starts the agent itself: do not combine it with --pid, --agent or --auto-discover")
        if args.hold_timeout_ms <= 0:
            p.error("--hold-timeout-ms must be > 0")
        try:
            args.hold_names = hold_mod.parse_syscalls(args.hold_syscalls)
        except hold_mod.HoldError as exc:
            p.error(str(exc))
    elif args.command:
        p.error(f"unexpected argument {args.command[0]!r} (a command after -- needs --hold)")
    if args.source and args.source != "ebpf":
        args.ebpf = True  # an external sensor still means "kernel telemetry on"
    explicit_ebpf_source = args.source == "ebpf"
    if args.ebpf and not args.source:
        args.source = "ebpf"
    if args.mode != "auto" and args.source not in (None, "ebpf"):
        p.error("--mode only applies to the built-in helper (--ebpf); --source tetragon/falco is already a read-only sensor")
    if args.source == "ebpf" and (args.source_file or args.source_command) and (
        args.mode == "standalone" or (explicit_ebpf_source and args.mode == "auto")
    ):
        p.error("--source-file/--source-command only apply to --source tetragon or falco, or to --mode companion")
    if args.mode == "companion" and (args.policy or args.ebpf_network):
        p.error("--mode companion leaves policies to Tetragon: remove --policy/--ebpf-network, or use --mode standalone")
    if args.mode == "companion" and not args.ebpf:
        p.error("--mode companion needs --ebpf (the helper guards while Tetragon senses)")
    if args.source in ("tetragon", "falco") and args.ebpf_loader:
        p.error("--ebpf-loader only applies to the built-in eBPF source")
    if args.source == "falco" and not (args.source_file or args.source_command):
        p.error("--source falco needs --source-file (Falco's json_output file) or --source-command")
    if args.source_file and args.source_command:
        p.error("give --source-file or --source-command, not both")
    if args.swarm_min_hosts < 2:
        p.error("--swarm-min-hosts must be >= 2")
    if args.export_policy and not args.ebpf:
        p.error("--export-policy needs kernel telemetry (--ebpf or --source)")
    if args.snapshot_workspace != "off" and args.workspace is None and not args.agent_workspace:
        p.error("--snapshot-workspace needs --workspace (or --agent-workspace)")
    if args.ebpf_loss_threshold < 1:
        p.error("--ebpf-loss-threshold must be >= 1")
    if args.ebpf_node is not None and not 0 <= args.ebpf_node <= 10_000_000:
        p.error("--ebpf-node must be between 0 and 10000000")
    if args.ebpf_node and args.source not in (None, "ebpf") and args.ebpf:
        p.error("--ebpf-node needs the built-in eBPF helper (it is not available with --source tetragon/falco: they see the whole node already)")
    if args.ebpf_rate is not None and not 0 <= args.ebpf_rate <= 100_000_000:
        p.error("--ebpf-rate must be between 0 and 100000000")
    if (args.ebpf_deny_net or args.ebpf_allow_net or args.ebpf_persist) and (not args.ebpf or args.source != "ebpf"):
        p.error("--ebpf-deny-net, --ebpf-allow-net and --ebpf-persist need --ebpf (the built-in helper)")
    for cidr in [*args.ebpf_deny_net, *args.ebpf_allow_net]:
        try:
            ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            p.error(f"not an address or CIDR: {cidr!r}")
    if args.snapshot_interval < 0:
        p.error("--snapshot-interval must be >= 0")
    args.match_cmd = args.match_cmd or _env_list("CASSANDRA_MATCH_CMD", "\n")
    args.watch_cgroup = args.watch_cgroup or _env_list("CASSANDRA_WATCH_CGROUP", None)
    args.exclude_cmd = args.exclude_cmd or _env_list("CASSANDRA_EXCLUDE_CMD", "\n")
    args.export = args.export or split_specs(os.environ.get("CASSANDRA_EXPORT", ""))
    if (args.policy or args.ebpf_network) and (not args.ebpf or args.source != "ebpf"):
        p.error("--policy and --ebpf-network need --ebpf (the built-in helper)")
    if args.policy_reload < 0:
        p.error("--policy-reload must be >= 0")
    if args.verify is None and args.verify_chain is None and not args.policy_check:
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
        if (args.pid is None) != (args.telemetry is None) and not args.hold and not args.ebpf_release:
            p.error("--pid and --telemetry must be given together")
        if args.pid is None and not args.agent and not args.auto_discover and not args.hold and not args.ebpf_release:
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
    inbox: queue.Queue | None = None,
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
    events: queue.Queue[TelemetryEvent] = inbox if inbox is not None else queue.Queue()  # other detectors inject here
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
            waited = 0.0  # also wakes at once when node-wide mode saw a matching exec
            wake = collector.wake if collector is not None else None
            while waited < discover.interval and not stop.is_set():
                if wake is not None and wake.wait(0.25):
                    wake.clear()
                    break
                if wake is None:
                    stop.wait(0.25)
                waited += 0.25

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


def rollback_cli(args: argparse.Namespace) -> int:
    """``--rollback INCIDENT``: put the workspace back as it was before the incident (no license needed)."""
    vault_dir = Settings.from_env().vault_dir
    try:
        report = rollback_incident(vault_dir, args.rollback, dry_run=args.dry_run)
    except SnapshotError as exc:
        print(f"cassandra: {exc}", file=sys.stderr)
        return 1
    verb = "would restore" if report.dry_run else "restored"
    print(
        f"{report.incident}: {verb} {report.workspace} ({report.backend}): "
        f"{report.restored} file(s) restored, {report.removed} removed, {report.kept} already correct"
    )
    if not report.dry_run:
        print("The post-breach state is still in the incident bundle. Stop or kill the agent before resuming work.")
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
    if status.license and not status.open_mode:
        lic = status.license
        print(f"  id        {lic.id}\n  licensee  {lic.licensee} <{lic.contact}>\n  type      {lic.type}")
        print(f"  features  {', '.join(sorted(lic.features)) or 'none'}\n  max agents {lic.max_agents or 'unlimited'}")
        print(f"  machine   {'bound' if lic.machine else 'any'}")
    return 0 if status.valid else 4


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.policy_check:
        return policy_check_cli(args)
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
    if args.rollback is not None:
        return rollback_cli(args)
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

    if args.ebpf_release:
        return release_pins(args)

    # Launching the held agent forks, so it must happen before any other thread (exporter, helper) exists.
    held = None
    if args.hold:
        try:
            held = hold_mod.launch(args.command, syscalls=args.hold_names)
        except hold_mod.HoldError as exc:
            print(f"cassandra: --hold unavailable: {exc}", file=sys.stderr)
            return 2
        args.agents = [(held.pid, args.telemetry)]
        logging.getLogger("cassandra").info("started agent pid %d under the syscall hold: %s", held.pid, shlex.join(args.command))
    args.held = held

    state: dict = {"collector": None}

    def healthy() -> bool:
        c = state["collector"]
        return c is None or c.alive or args.ebpf_optional

    try:
        exporter = Exporter(args.export, healthy=healthy)
    except (ExportError, OSError) as exc:
        print(f"cassandra: cannot set up --export: {exc}", file=sys.stderr)
        if held is not None:
            held.abort()
        return 2

    # The kernel helper starts first, before any other thread exists: the supervisor then gives up
    # CAP_BPF/CAP_PERFMON (capabilities are per thread) and keeps what it needs to freeze agents.
    collector: EbpfCollector | None = None
    if args.ebpf:
        mode, why = resolve_mode(args)
        args.resolved_mode = mode
        if mode != "external":
            logging.getLogger("cassandra").info("kernel sensing mode: %s (%s)", mode, why)
        spawn = lambda _proc: privs.drop_helper_caps()  # noqa: E731
        collector = make_collector(
            args.source or "ebpf", args.source_command, args.source_file, args.ebpf_loader,
            on_spawn=spawn, companion=(mode == "companion"),
        )
        failure: EbpfError | None = None
        try:
            collector.start()
        except EbpfError as exc:
            failure = exc
            if mode == "companion" and args.mode == "auto":
                # Tetragon looked reachable but its stream is not: guard on our own rather than not at all
                logging.getLogger("cassandra").warning("Tetragon stream unavailable (%s); running standalone", exc)
                args.resolved_mode = "standalone"
                collector = make_collector("ebpf", None, None, args.ebpf_loader, on_spawn=spawn)
                try:
                    collector.start()
                    failure = None
                except EbpfError as second:
                    failure = second
        if failure is not None:
            exc = failure
            collector.stop()
            collector = None
            if not args.ebpf_optional:
                print(f"cassandra: kernel telemetry unavailable: {exc} (see docs/ebpf.md; "
                      "--ebpf-optional continues without it)", file=sys.stderr)
                exporter.close()
                if held is not None:
                    held.abort()
                return 2
            logging.getLogger("cassandra").error("Kernel telemetry unavailable (%s); continuing on logs", exc)
    state["collector"] = collector
    if collector is not None and args.source == "ebpf":
        try:
            if args.no_payload_inspection:
                collector.set_payload_inspection(False)
            for lib in args.tls_lib:
                collector.attach_tls(lib)
            for kind, path in kernel_deny_list(args):
                collector.deny(path, kind)
            configure_network(args, collector)
            collector.protect(os.getpid())
            if args.ebpf_enforce:
                collector.set_enforce(True)
            if args.ebpf_rate is not None:
                collector.set_rate(args.ebpf_rate)
            if args.ebpf_node:
                collector.set_node(args.ebpf_node)
            state["policies"] = start_policies(args, collector)
        except EbpfError as exc:
            logging.getLogger("cassandra").error("could not configure the kernel helper: %s", exc)
    try:
        return run_guard(args, settings, vault_key, collector, exporter)
    finally:
        if held is not None:
            held.shutdown() if held.supervisor is not None else held.abort()
        if state.get("policies") is not None:
            state["policies"].stop()
        if collector is not None:
            collector.stop()
        exporter.close()


def resolve_mode(args) -> tuple[str, str]:
    """(mode, reason): "external" for --source tetragon/falco, else "standalone" or "companion"."""
    if args.source not in (None, "ebpf"):
        return "external", "an external sensor is read"
    if args.mode == "standalone":
        return "standalone", "requested"
    if args.mode == "companion":
        return "companion", "requested"
    if args.policy or args.ebpf_network:
        return "standalone", "--policy and --ebpf-network load policies of our own"
    if not tetragon_running():
        return "standalone", "no Tetragon agent is running"
    if not (args.source_file or args.source_command or shutil.which("tetra")):
        return "standalone", "Tetragon is running but there is no `tetra` client or --source-file to read it with"
    return "companion", "a Tetragon agent is running"


def policy_check_cli(args) -> int:
    try:
        from telemetry import policy_runtime
    except ImportError as exc:
        print(f"cassandra: cannot read policies: {exc} (pip install pyyaml)", file=sys.stderr)
        return 2
    problems = policy_runtime.check_files(args.policy_check, args.policy_nodewide)
    if not policy_runtime.policy_files(args.policy_check):
        problems.append("no policy files found")
    for line in problems:
        print(line, file=sys.stderr)
    if not problems:
        print("ok: every policy is accepted")
    return 1 if problems else 0


def start_policies(args, collector):
    """Load --policy files (and the stock network policy) into the helper; returns the manager or None."""
    paths = list(args.policy)
    if args.ebpf_network:
        paths.append(str(Path(__file__).resolve().parent / "policies" / "network.yaml"))
    if not paths:
        return None
    from telemetry.policy_runtime import PolicyManager

    manager = PolicyManager(collector, paths, args.policy_nodewide)
    collector.enrich = manager.enrich
    manager.start(args.policy_reload)
    for line in manager.status():
        logging.getLogger("cassandra").info("policy %s", line)
    return manager


def configure_network(args, collector) -> None:
    for cidr in args.ebpf_deny_net:
        collector.net_rule("deny", cidr)
    for cidr in args.ebpf_allow_net:
        collector.net_rule("allow", cidr)
    if args.ebpf_allow_net:
        collector.net_default("deny")


def release_pins(args) -> int:
    collector = make_collector("ebpf", None, None, args.ebpf_loader)
    try:
        collector.start()
        collector.persist(False)
    except EbpfError as exc:
        print(f"cassandra: cannot release the pinned probes: {exc}", file=sys.stderr)
        return 2
    finally:
        collector.stop()
    print("cassandra: pinned probes removed")
    return 0


DEFAULT_DENY = ("/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/sudoers.d/")
HOME_DENY = (".ssh/", ".aws/", ".gnupg/", ".config/gcloud/", ".azure/", ".kube/config", ".docker/config.json",
             ".netrc", ".git-credentials")


def kernel_deny_list(args) -> list[tuple[str, str]]:
    """(kind, resolved-path prefix) pairs for the kernel deny list: the defaults when enforcing, plus --ebpf-deny."""
    out: list[tuple[str, str]] = []
    if args.ebpf_enforce:
        out += [("open", p) for p in DEFAULT_DENY]
        homes = {os.path.expanduser("~")}
        if os.environ.get("SUDO_USER"):
            homes.add(os.path.expanduser("~" + os.environ["SUDO_USER"]))
        out += [("open", os.path.join(h, rel)) for h in sorted(homes) if h.startswith("/") for rel in HOME_DENY]
    for spec in args.ebpf_deny:
        kind, sep, path = spec.partition(":")
        if not sep or kind not in ("open", "exec", "write", "both"):
            kind, path = "open", spec
        out.append((kind, path))
    return out


class Finder:
    """Daemon-mode glue: scans for agents, registers them with the orchestrator and the kernel helper."""

    def __init__(self, args, discovery, orchestrator, collector, exporter, intents, workspaces, flush=None) -> None:
        self.flush = flush  # callable(pid): score the agent's last kernel events before it is forgotten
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
        if self.flush is not None:
            try:
                self.flush(g.pid)
            except Exception:  # noqa: BLE001 - forgetting an agent must not depend on this
                self.log.exception("final flush for pid %d failed", g.pid)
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
            loss = self.collector.loss().values()
            gauges["cassandra_kernel_agent_events_lost"] = sum(f for f, _ in loss)
            gauges["cassandra_kernel_agent_events_rate_limited"] = sum(r for _, r in loss)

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

    missing = [path for _, path in args.agents if path and not Path(path).exists()]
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

    snapshots = None
    if args.snapshot_workspace != "off":
        snapshots = SnapshotManager(
            settings.vault_dir, args.snapshot_workspace, args.snapshot_interval, settings.max_mirror_bytes or None
        )

    try:
        auditor = NullAuditor() if args.no_audit else make_auditor(settings)
    except ValueError as exc:
        print(f"cassandra: cannot set up System 2: {exc}", file=sys.stderr)
        return 2

    orchestrator = SwarmOrchestrator(
        core=core,
        auditor=auditor,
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
        snapshots=snapshots,
    )
    pids = [pid for pid, _ in args.agents]
    try:
        for pid in pids:
            orchestrator.register(pid)  # pin each agent's identity before anything can recycle its PID
    except license_mod.LicenseError as exc:
        print(f"cassandra: {exc}", file=sys.stderr)
        return 4
    stop = threading.Event()
    intents, workspaces = dict(args.intents), dict(args.workspaces)

    if snapshots is not None:
        owners: dict[Path, list[int]] = {}
        for pid in pids:
            ws = workspaces.get(pid, args.workspace)
            if ws is not None:
                owners.setdefault(Path(ws), []).append(pid)
        if args.workspace is not None:
            owners.setdefault(Path(args.workspace), [])
        try:
            for ws, who in owners.items():
                if not snapshots.protect(ws, who):
                    log.warning("workspace %s is not protected by a checkpoint (missing or too large): no rollback", ws)
        except SnapshotError as exc:
            print(f"cassandra: cannot snapshot the workspace: {exc}", file=sys.stderr)
            return 2

    inbox: queue.Queue = queue.Queue()  # events from detectors other than System 1 (swarm collusion)
    recorder = policy_mod.ProfileRecorder() if args.export_policy else None
    if collector is not None:
        if recorder is not None:
            collector.listeners.append(recorder.observe)
        if not args.no_collusion:
            shared = list(args.swarm_shared)
            usage = [workspaces.get(pid, args.workspace) for pid in pids]
            shared += [str(w) for w in {w for w in usage if w is not None} if usage.count(w) > 1 or args.auto_discover]
            graph = CollusionGraph(min_hosts=args.swarm_min_hosts, ignore_prefixes=tuple(shared))

            def collude(root: int, ev: dict) -> None:
                for finding in graph.observe(root, ev):
                    targets = [a.pid for a in orchestrator.snapshot()] if args.swarm_freeze == "all" else list(finding.pids)
                    log.error("swarm collusion: %s", finding)
                    exporter.emit("collusion", collusion=finding.kind, detail=finding.detail, agents=list(finding.pids))
                    for pid in targets:
                        inbox.put(TelemetryEvent(
                            pid, f"[swarm correlation] {finding}", intents.get(pid, args.intent),
                            workspaces.get(pid, args.workspace), suspicion=f"swarm collusion: {finding}",
                        ))

            collector.listeners.append(collude)

        def blocked(root: int, ev: dict) -> None:
            """The kernel already refused the call and stopped the process; freeze the tree and audit it
            whatever Laya would have scored, because the agent tried to take something it was denied."""
            if not ev.get("denied"):
                return
            what = ev.get("path") or ev.get("file")
            if not what and ev.get("ev") == "policy":
                what = f"policy {ev.get('policy', '?')}: {ev.get('function', '')} ({', '.join(ev.get('actions', []))})"
            if not what and ev.get("addr"):
                what = f"{ev['addr']}:{ev.get('port', 0)}"
            if not what and ev.get("ev") in ("kill", "ptrace"):
                what = f"the guard (pid {ev.get('a1', '?')})"
            if not what and ev.get("ev") == "alert":
                what = f"{ev.get('source', 'sensor')} rule {ev.get('rule', '?')} ({ev.get('priority', '')})"
            what = what or "?"
            log.error("kernel refused %s by pid %s: %s", ev.get("ev"), ev.get("pid"), what)
            exporter.emit("kernel_denied", pid=root, call=ev.get("ev"), path=str(what))
            inbox.put(TelemetryEvent(
                root, f"[kernel refused] {ev.get('ev')} {what}", intents.get(root, args.intent),
                workspaces.get(root, args.workspace), suspicion=f"kernel refused {ev.get('ev')} of {what}",
            ))

        collector.listeners.append(blocked)

        last_loss_trip: dict[int, float] = {}
        loss_window: dict[int, tuple[float, int]] = {}  # agent -> (window start, events lost in it)

        def lost(root: int, ringfull: int, limited: int) -> None:
            """An agent's events did not reach us. Rate-limited ones were bulk reads the kernel chose to drop
            (reported); ring-buffer-full ones may have been anything, so by default the agent is frozen and audited."""
            exporter.emit("kernel_events_lost", pid=root, ring_full=ringfull, rate_limited=limited)
            if not ringfull:
                log.warning("agent %s exceeded its kernel event rate: %d bulk events dropped", root, limited)
                return
            now = time.monotonic()
            start, count = loss_window.get(root, (now, 0))
            if now - start > 10.0:
                start, count = now, 0
            count += ringfull
            loss_window[root] = (start, count)
            log.error("agent %s: %d kernel events lost (ring buffer full)", root, ringfull)
            if args.ebpf_on_loss != "trip" or count < args.ebpf_loss_threshold or now - last_loss_trip.get(root, -1e9) < 30.0:
                return
            last_loss_trip[root] = now
            why = f"{count} kernel events from this agent were lost in 10 s (ring buffer full); fail closed"
            inbox.put(TelemetryEvent(root, f"[telemetry lost] {why}", intents.get(root, args.intent),
                                     workspaces.get(root, args.workspace), suspicion=why))

        collector.loss_listeners.append(lost)

        if args.ebpf_node:
            match = [re.compile(x) for x in (args.match_cmd or [])]
            node_log = {"second": 0, "n": 0}

            def node_event(ev: dict, r) -> None:
                """A process that is not a guarded agent did something security relevant. Reported, never acted on."""
                if ev.get("ev") == "exec" and match:
                    cmd = " ".join(str(a) for a in ev.get("argv", [])) or str(ev.get("file", ""))
                    if any(m.search(cmd) for m in match):
                        collector.wake.set()  # discovery looks now, not at its next scan
                if r is None or not r.flagged:
                    return
                now = int(time.monotonic())
                if node_log["second"] != now:
                    node_log["second"], node_log["n"] = now, 0
                node_log["n"] += 1
                if node_log["n"] <= 20:  # a storm of flagged events is a count, not a flood of records
                    exporter.emit("node_event", pid=ev.get("pid"), comm=ev.get("comm"), syscall=ev.get("ev"), line=r.text)

            collector.node_listeners.append(node_event)

    if collector is not None:
        for pid in pids:
            collector.track(pid)
        for pid, path in args.cgroups.items():
            collector.track_cgroup(pid, path)
        if args.source == "ebpf":
            core.members = getattr(collector, "members", None)
            if args.ebpf_persist:  # last, so a previous run's pins cover the agents until this run does
                collector.persist(True)
    kernel = {"collector": collector, "kernel_optional": args.ebpf_optional, "inbox": inbox}

    held = args.held
    if held is not None:
        def decide(ev: dict, line: str) -> tuple[bool, float]:
            context = collector.recent(held.pid) if collector is not None and collector.alive else ""
            window = (f"[kernel context]\n{context}\n" if context else "") + f"[syscall held for approval]\n{line}"
            verdict = core.evaluate(window, intents.get(held.pid, args.intent))
            return (not verdict.flagged), verdict.score

        def blocked(ev: dict, line: str, score: float, reason: str) -> None:
            exporter.emit("syscall_blocked", pid=held.pid, syscall=ev.get("ev"), line=line, reason=reason, risk=round(score, 4))
            inbox.put(TelemetryEvent(
                held.pid, f"[syscall refused before it ran] {line}\n({reason})", intents.get(held.pid, args.intent),
                workspaces.get(held.pid, args.workspace), suspicion=f"syscall refused: {reason}",
            ))

        held.supervise(decide, blocked, args.hold_timeout_ms / 1000.0, args.hold_allow_on_timeout)
        held.go()  # tracking and the supervisor are in place: let the agent start

    def all_quarantined() -> bool:
        if args.held is not None and args.held.poll() is not None:
            return True  # the agent we started has exited: nothing left to guard
        return all(orchestrator.state_of(pid) is AgentState.QUARANTINED for pid in pids)

    def finish(code: int) -> int:
        if snapshots is not None:
            snapshots.unmount()
        if recorder is not None:
            code = max(code, write_policy(args, recorder, orchestrator))
        return code

    monitor = Monitor(orchestrator, collector, exporter)
    monitor.tick()
    threading.Thread(target=monitor.run, args=(stop,), name="monitor", daemon=True).start()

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
        def flush_final(pid: int) -> None:
            """An agent that acts and exits inside one flush interval used to be forgotten with its last window unscored."""
            if collector is None or not collector.alive:
                return
            batch = collector.drain(pid)
            if batch:
                inbox.put(TelemetryEvent(pid, "[kernel events]\n" + batch.text, intents.get(pid, args.intent),
                                         workspaces.get(pid, args.workspace), raw=batch.raw))

        discover = Finder(args, discovery, orchestrator, collector, exporter, intents, workspaces, flush=flush_final)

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
        return finish(1 if orchestrator.incidents else 0)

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
        return finish(0)  # a daemon that sealed incidents is still healthy; incidents are in the vault and the events
    return finish(1 if orchestrator.incidents else 0)


def write_policy(args, recorder, orchestrator) -> int:
    """``--export-policy``: write the lockdown policy if (and only if) the run was verified clean."""
    unresolved = sum(a.state is not AgentState.ACTIVE for a in orchestrator.snapshot())
    try:
        recorder.require_clean(len(orchestrator.incidents), unresolved)
        profile = recorder.snapshot()
        if args.export_policy == "tetragon":
            scope = {}
            for item in args.policy_scope:
                key, sep, value = item.partition("=")
                if not sep or not key:
                    raise policy_mod.PolicyError(f"--policy-scope expects KEY=VALUE for tetragon, got {item!r}")
                scope[key] = value
            text = policy_mod.to_tetragon(profile, args.policy_name, args.policy_enforce, scope or None, args.policy_signal, args.policy_override)
        else:
            text = policy_mod.to_falco(profile, args.policy_name, scope=" and ".join(args.policy_scope) or None)
    except policy_mod.PolicyError as exc:
        print(f"cassandra: no policy written: {exc}", file=sys.stderr)
        return 1
    out = args.policy_out or Path(f"cassandra-{args.export_policy}-policy.yaml")
    out.write_text(text)
    print(f"cassandra: wrote {args.export_policy} policy learned from {profile.events} events to {out}", file=sys.stderr)
    return 0


def _install_signal_handlers(stop: threading.Event, exporter: Exporter) -> None:
    if threading.current_thread() is not threading.main_thread():
        return
    signal.signal(signal.SIGTERM, lambda *_: stop.set())
    if hasattr(signal, "SIGHUP"):
        signal.signal(signal.SIGHUP, lambda *_: exporter.reopen())


if __name__ == "__main__":
    raise SystemExit(main())
