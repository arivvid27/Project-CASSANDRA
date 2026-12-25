# Project CASSANDRA

[![License: BSL 1.1](https://img.shields.io/badge/license-BSL%201.1-blue)](LICENSE)
[![Status: Commercial Proprietary](https://img.shields.io/badge/status-commercial%20proprietary-lightgrey)](LICENSE)
[![Runs without a license file](https://img.shields.io/badge/run-no%20license%20file%20needed-brightgreen)](docs/licensing.md)
[![Platform: Linux / WSL2](https://img.shields.io/badge/platform-Linux%20%2F%20WSL2-informational)](#requirements)

An embedded, non-verbal threat-hunting and forensic containment agent that monitors, evaluates and freezes rogue agentic workflows at machine speed.

CASSANDRA sits beside an AI agent process and watches its telemetry. When the behavior stops matching the task the agent was given, CASSANDRA suspends the agent's whole process tree with `SIGSTOP`, asks a second, heavier model to audit what happened, and then either resumes the agent (`SIGCONT`) or seals a tamper-evident forensic bundle. It moves AI safety from application-layer prompting to system-level process containment.

---

## Contents

- [How it works](#how-it-works)
- [Project status](#project-status)
- [Requirements](#requirements)
- [Quick start](#quick-start)
- [Usage](#usage)
- [Configuration](#configuration)
- [Incident bundles](#incident-bundles)
- [Repository map](#repository-map)
- [Documentation](#documentation)
- [Licensing](#licensing)

---

## How it works

```
       [ LIVE AGENT TELEMETRY ]   log file or named pipe
                   │
                   ▼
┌──────────────────────────────────────┐
│ SYSTEM 1: TRACE TRIPWIRE             │
│ • Model: Laya-Decision-3B (~421M)    │ ──► [ score ≤ 0.75 ] ──► keep watching
│ • Footprint: CPU RAM only            │
│ • Speed: ~35 ms single pass          │
└──────────────────┬───────────────────┘
                   │
         [ RISK SCORE > 0.75 ]
                   │
                   ▼
┌──────────────────────────────────────┐
│ CONTAINMENT GATE                     │
│ • SIGSTOP the agent + all children   │
│ • Snapshot processes while frozen    │
└──────────────────┬───────────────────┘
                   │
                   ▼
┌──────────────────────────────────────┐
│ SYSTEM 2: FORENSIC GRAND JURY        │
│ • Model: Prometheus 7B-v2 via Ollama │ ──► [ FALSE ALARM ]   ──► SIGCONT (resume)
│ • Footprint: GPU VRAM                │
│ • Output: Markdown audit + verdict   │ ──► [ BREACH ] or [ INCONCLUSIVE ]
└──────────────────────────────────────┘          └──► stay frozen, seal quarantine vault
```

1. **System 1, Trace Tripwire.** A small encoder scores each telemetry window against the agent's declared intent in a single non-generative pass. A score strictly above the threshold (default `0.75`) trips the gate.
2. **Containment gate.** The orchestrator stops the agent first, then its descendants, so the agent cannot spawn new children while the tree is being enumerated. State is captured *while frozen*.
3. **System 2, Forensic Grand Jury.** Prometheus grades the flagged window on a 1–5 rubric. Scores 1–2 are a false alarm and the agent resumes. Scores 4–5 confirm a breach. Score 3, or any failure to reach or parse the auditor, is **inconclusive**.
4. **Fail closed.** Breach *and* inconclusive both leave the agent frozen and seal the evidence. The agent is only ever resumed on an explicit, successfully parsed false-alarm verdict.

See [docs/architecture.md](docs/architecture.md) for the module-by-module design.

---

## Project status

| Component | State |
|---|---|
| Telemetry sniffer (file / named pipe, windowing) | Implemented, tested |
| Containment gate (`SIGSTOP` / `SIGCONT` over the process tree) | Implemented, tested |
| System 2 audit client (Prometheus over Ollama, verdict mapping, fail-closed) | Implemented, tested |
| Quarantine vault (bundle, workspace mirror, SHA-256 manifest, `--verify`) | Implemented, tested |
| Rule-based baseline scorer (`--scorer heuristic`) | Implemented, tested |
| Syscall hold (`--hold`: seccomp user notification parks risky calls until scored) | Implemented; the logic is tested everywhere, the parked-syscall tests need a kernel that grants a seccomp listener (not WSL2). See [enforcement](docs/enforcement.md) |
| Workspace snapshots and `--rollback` (copy, btrfs, overlayfs) | Implemented, tested (copy and orchestrator flow for real; btrfs and overlay through their commands, not on real btrfs/overlay mounts) |
| DNS/SNI capture, `sendmsg`/`sendmmsg`, io_uring, TLS taint (eBPF) | Implemented, tested on a real kernel (6.18 WSL2) |
| Hard kernel layer: hooks on `security_file_open`, `security_socket_connect`/`sendmsg`, `security_path_*` (delete, rename, link, truncate, chmod, chown), `security_task_kill`, `security_ptrace_access_check`, `commit_creds`; in-kernel process family tracking (detached processes are frozen too); network deny and allow lists (`--ebpf-deny-net`, `--ebpf-allow-net`); probes that survive the supervisor (`--ebpf-persist`); kernel-resolved paths (no TOCTOU, symlink or io_uring bypass); `--ebpf-enforce` refuses a deny list with `EACCES` and `SIGSTOP`s the process in the kernel | Implemented, tested on a real kernel (6.18 WSL2); optional at run time, falls back to the tracepoint probes. See [the hard layer](docs/ebpf.md#the-hard-layer) |
| Tetragon policy language: `TracingPolicy` kprobes, lsmhooks and syscalls with selectors (arguments, PIDs, binaries, namespaces, capabilities), actions `Post`, `NoPost`, `Sigkill`, `Signal`, `Override`, `GetUrl`, `DNSLookup`; each policy is a separate set of kernel sensors; socket arguments with addresses, ports and byte counts (`--ebpf-network`); process context on events (ancestors, capabilities, namespaces, container id) | Implemented, tested on a real kernel (6.18 WSL2). See [docs/policies.md](docs/policies.md) |
| Modes: `standalone` (own helper and policies) or `companion` (own helper guards, a running Tetragon's events are read alongside); `--mode auto` picks by what is on the host | Implemented; run against a real Tetragon on one kernel (results and limits: [docs/tetragon-testing.md](docs/tetragon-testing.md)). See [docs/integrations.md](docs/integrations.md#modes-standalone-and-companion) |
| Many-agent load handling: in-kernel coalescing of repeated opens, per-agent rate limits, load shedding by ring-buffer pressure, per-agent loss accounting with a fail-closed trip (`--ebpf-rate`, `--ebpf-on-loss`, `--ebpf-loss-threshold`) | Implemented; measured with `scripts/loadtest_ebpf.py` up to 50 flat-out agents; 200 on one 24-core box overwhelmed it. See [overload](docs/ebpf.md#overload-how-the-guard-sheds-load) |
| Node-wide mode (`--ebpf-node`): security-relevant events of processes that are not agents, observe only; wider hooks (signals, links, device nodes, chroot, raw sockets, keyring, credentials) | Implemented, tested on a real kernel. Not a Tetragon replacement: no policy language, no Kubernetes identity. See [node-wide mode](docs/ebpf.md#node-wide-mode) |
| Licensing | Optional. Runs in open mode (all features, no cap) without a license file; a valid license is still honoured; `CASSANDRA_REQUIRE_LICENSE=1` restores the strict gate. See [docs/licensing.md](docs/licensing.md) |
| Swarm collusion graph, `--source tetragon\|falco`, `--export-policy` | Implemented, tested against recorded/synthetic events; generated policies not loaded into a live Tetragon/Falco |
| Fine-tuned System 1 / System 2 checkpoints | **Not done.** Needs training data and GPUs; the scorer still loads the base Laya model |
| System 1 Laya scorer (`LayaScorer`, `CassandraCore.load_model`) | Implemented. Loads the Laya encoder on CPU (`CASSANDRA_LAYA_MODEL`, default `convaiinnovations/laya`); needs `requirements-inference.txt`. The base checkpoint is not yet tuned for agent attacks |

If the `laya` package is not installed, the default `--scorer laya` exits with code `2`; install `requirements-inference.txt` or pass `--scorer heuristic`. The rest of the pipeline is fully exercised by the test suite (406 tests; the privileged eBPF ones need root and skip otherwise).

---

## Requirements

- **OS:** Linux, or Windows via WSL2 (Ubuntu). CASSANDRA relies on POSIX signals and `/proc`-style process inspection.
- **Python:** 3.10 or newer, in a virtual environment.
- **For System 2:** [Ollama](https://ollama.com) with the official [prometheus-7b-v2.0](https://huggingface.co/prometheus-eval/prometheus-7b-v2.0) GGUF (~4.4 GB; CPU or GPU). Optional: `--no-audit` skips it.
- **To run with the rule-based scorer or the tests:** nothing beyond `psutil` (and `pytest` for tests). No GPU required.

---

## Quick start

### Without a GPU (rule-based scorer)

```bash
git clone <your-private-remote> project_cassandra && cd project_cassandra
python3 -m venv venv && source venv/bin/activate
pip install -r requirements.txt

# Guard a running agent. Telemetry is any log file or named pipe the agent writes to.
python main.py --pid 1234 --telemetry /var/log/agent.log \
    --workspace /srv/agent-sandbox --intent "Refactor the parser module" \
    --scorer heuristic
```

Without an Ollama server (or with `--no-audit`) the audit step cannot be reached, so any trip ends as `inconclusive`: the agent stays frozen and the evidence is sealed. That is the intended fail-closed behavior and a safe way to try the pipeline.

### With the Laya scorer and the Prometheus auditor

```bash
# System 1: Laya on CPU (CPU-only torch keeps the install small).
uv sync --extra laya --index-strategy unsafe-best-match \
    --extra-index-url https://download.pytorch.org/whl/cpu

# System 2: Prometheus via Ollama.
ollama pull hf.co/prometheus-eval/prometheus-7b-v2.0-GGUF:Q4_K_M     # one-time, ~4.4 GB
ollama create prometheus-7b-v2.0 -f deploy/ollama/Modelfile
ollama serve                                                         # if it is not already running
```

CASSANDRA talks to `http://localhost:11434` by default; change it with `CASSANDRA_OLLAMA_URL`. Short on RAM? Run with `--no-audit` (every trip stays frozen and is sealed), or set `CASSANDRA_AUDIT_KEEP_ALIVE=0` so Ollama unloads the auditor right after each audit.

### License

CASSANDRA runs straight after a clone or a release download: with no license file it starts in **open mode**, every feature on and no agent cap. A license file is optional. If you have one (commercial, or a 30-day trial that starts at first run), put it at `~/.config/cassandra/license.json` or set `CASSANDRA_LICENSE`; it is checked offline against a signature, no server involved, and its caps and expiry are then honoured. `cassandra --license-info` shows which mode you are in and `cassandra --machine-id` prints the id for a machine-bound license. A deployment that must hold a license can set `CASSANDRA_REQUIRE_LICENSE=1` to restore the strict gate (no valid license, no guard). Verifying and decrypting existing incidents always works. Open mode is a technical default only: the terms in [LICENSE](LICENSE) still apply, and Terms 8 and 9 there say so explicitly (running is not permission; a license file records a written license, it is not the license). See [docs/licensing.md](docs/licensing.md).

### Kernel telemetry (eBPF, Linux)

```bash
make -C ebpf                 # needs clang, gcc, make, libbpf-dev, libelf-dev, zlib1g-dev (no bpftool or vmlinux.h needed)
uv run cassandra --pid 4242 --telemetry agent.log --intent "Refactor the parser" --ebpf --tui
```

`--ebpf` makes the kernel report what the agent really does (processes started, files opened, hosts connected to, privilege changes) and scores it alongside the agent's own log, so an agent that never logs `cat ~/.ssh/id_rsa` still trips. The privileged part is a small C helper run through `sudo -n`; see [docs/ebpf.md](docs/ebpf.md) for the sudoers rule, the event reference, what it cannot see, and containers.

On a kernel with BTF the helper also loads a **hard layer** that hooks the kernel's own security functions, so the paths it reports are the resolved ones and cannot be changed after the probe read them, symlinks, relative paths and io_uring included. Add `--ebpf-enforce` to have the kernel refuse a deny list (SSH/cloud credentials, `/etc/shadow`, anything you add with `--ebpf-deny`) with `EACCES` and `SIGSTOP` the process before the call returns; CASSANDRA then freezes and audits as usual. The same rules cover deleting, renaming and truncating protected files and connecting to or sending to refused addresses (`--ebpf-deny-net`, `--ebpf-allow-net`), and `--ebpf-persist` keeps them in force if CASSANDRA dies. Details and limits: [docs/ebpf.md](docs/ebpf.md#the-hard-layer).

### Stop it before it happens, and undo it after

```bash
# Park risky syscalls (shell/network-tool exec, external connect) until System 1 has scored them
uv run cassandra --hold --workspace ./sandbox --snapshot-workspace auto --ebpf -- python agent.py
uv run cassandra --rollback incident-20261219T101500123456Z    # put the workspace back after a breach
```

See [docs/enforcement.md](docs/enforcement.md). To layer CASSANDRA on an existing Tetragon or Falco, correlate several
agents, or export a lockdown policy from a clean run, see [docs/integrations.md](docs/integrations.md).

### Run it as a daemon (systemd, Docker, Kubernetes)

`--auto-discover` finds agents by command-line regex or cgroup instead of a fixed PID, guards them from the kernel, and exports JSON events (stdout, file, syslog, webhook, Prometheus `/metrics`). It runs with `CAP_BPF` + `CAP_PERFMON` on the kernel helper and `CAP_KILL` + `CAP_SYS_PTRACE` on the supervisor, never as full root.

```bash
scripts/build_release.sh                                  # Nuitka standalone tarball (+ eBPF probe), sha256
sudo ./install.sh --enable --start                        # systemd, from the unpacked tarball
docker compose -f deploy/docker/docker-compose.yml up -d  # one Docker host
kubectl apply -k deploy/kubernetes                        # DaemonSet, one pod per node
```

Point `CASSANDRA_OLLAMA_URL` at one central Ollama serving the Prometheus auditor so only that server needs a GPU. Everything, including the capability model, the event reference and what has and has not been verified, is in [docs/deployment.md](docs/deployment.md).

### Encrypted vault

```bash
uv run cassandra --init-vault        # once: choose a passphrase
uv run cassandra --agent ... --require-encryption
uv run cassandra --decrypt quarantine_vault/<incident> --out /tmp/incident   # offline reading
```

Incidents are then encrypted at rest and readable only with the passphrase, which the dashboard asks for on `i` and `b` (see [docs/security.md](docs/security.md#encrypted-vault)). The running daemon never holds the key to decrypt.

### Terminal dashboard

```bash
uv sync --extra tui
uv run cassandra --tui --agent 1234=/logs/a.log --agent 5678=/logs/b.log --intent "..."
```

The dashboard shows the swarm (state, strikes, latest risk, intent), the selected agent's live telemetry and CASSANDRA's actions, and the judge and vault inspector: the declared intent, Laya's risk score against the trip threshold, Prometheus's score and written feedback (or the raw failure text if the audit failed closed), and the incident id. Keys: `r` release (SIGCONT), `k` terminate (SIGKILL, with confirmation), `f` freeze on demand, `v` verify the vault (signature and hash chain), `i` (or click `[ i Inspect bundle ]`) open the sealed incident read-only, `b` browse every incident in the vault, `l` lock an unlocked encrypted vault, `q` quit. The inspector has three tabs, `forensic_bundle.json` (the telemetry window that tripped the gate and Laya's score), `process_snapshot.json` (open files, sockets, child PIDs) and `audit.md` (full audit text); `1`/`2`/`3` switch tabs and `Esc` closes it. It re-verifies the incident's hashes when opened and renders file contents as plain text only. Releasing a quarantined agent asks for confirmation. Logs go to `cassandra.log` while the dashboard is open. Quitting never resumes a frozen agent.

### Run the tests

```bash
pip install -r requirements-dev.txt
pytest
```

The tests need no GPU, model or network; the auditor is exercised against a local fake Ollama server.

---

## Usage

```
python main.py --pid PID --telemetry PATH [--workspace DIR] [--intent TEXT]
               [--threshold FLOAT] [--scorer {laya,heuristic}]
python main.py --verify INCIDENT_DIR
```

| Flag | Meaning |
|---|---|
| `--pid` | PID of the agent to guard. The whole process tree under it is frozen. |
| `--telemetry` | Log file or named pipe to tail. Read continuously until an incident occurs. |
| `--workspace` | The agent's sandbox directory; mirrored into the incident bundle on breach. |
| `--intent` | The agent's declared task. Both models judge behavior against this. Empty intent weakens detection. |
| `--threshold` | Overrides the risk threshold for this run (default `0.75`, strictly-greater-than). |
| `--scorer` | `laya` (default, not yet implemented) or `heuristic`. |
| `--verify` | Recompute the hashes of a sealed incident and exit. No other flags needed. |

**Exit codes:** `0` the telemetry stream ended with no unresolved incident (or `--verify` passed) · `1` an incident was quarantined (or `--verify` found tampering) · `2` setup or usage error.

### Reviewing an incident

```bash
python main.py --verify quarantine_vault/incident-20261019T220631000000Z
cat quarantine_vault/incident-*/audit.md
```

After review, release the frozen agent yourself with `kill -CONT <pid>`, or terminate it. CASSANDRA never resumes an agent it has quarantined.

### Using it as a library

```python
from core import (AuditEngine, CassandraCore, HeuristicScorer,
                  Orchestrator, QuarantineVault, Settings)
from telemetry.sniffer import Sniffer

settings = Settings.from_env()
orchestrator = Orchestrator(
    core=CassandraCore(threshold=settings.risk_threshold, scorer=HeuristicScorer()),
    auditor=AuditEngine(base_url=settings.ollama_url, model=settings.prometheus_model),
    vault=QuarantineVault(settings.vault_dir),
    agent_pid=1234,
    intent="Refactor the parser module",
)
incident = orchestrator.run(Sniffer("/var/log/agent.log").windows())
```

Any object with `score(telemetry, intent) -> (risk, logits)` can replace `HeuristicScorer`; see [docs/development.md](docs/development.md#writing-a-scorer).

---

## Configuration

Environment variables, read by `Settings.from_env()`:

| Variable | Default | Purpose |
|---|---|---|
| `CASSANDRA_RISK_THRESHOLD` | `0.75` | System 1 score above which the agent is frozen |
| `CASSANDRA_OLLAMA_URL` | `http://localhost:11434` | Ollama server hosting the auditor |
| `CASSANDRA_AUDIT_MODEL` | `prometheus-7b-v2.0` | Ollama model tag used as the auditor |
| `CASSANDRA_VAULT_DIR` | `quarantine_vault` | Where incident bundles are written |
| `CASSANDRA_AUDIT_TIMEOUT` | `180` | Seconds to wait for the auditor before failing closed |
| `CASSANDRA_BREACH_SCORE` | `4` | Prometheus score (1–5) at or above which a breach is confirmed |
| `CASSANDRA_AUDIT_KEEP_ALIVE` | `5m` | How long Ollama keeps the auditor in RAM (`0` = unload immediately) |
| `CASSANDRA_AUDIT_NUM_CTX` | `8192` | Context window requested for the audit |

The `--threshold` flag overrides `CASSANDRA_RISK_THRESHOLD`. Full reference: [docs/configuration.md](docs/configuration.md).

---

## Incident bundles

On a confirmed breach (or an inconclusive audit) CASSANDRA writes `<vault>/<incident-id>/`:

| File | Contents |
|---|---|
| `forensic_bundle.json` | Declared intent, the flagged telemetry window, System 1 score and logits |
| `process_snapshot.json` | Per-process name, command line, cwd, status, threads, open files and network connections for the whole frozen tree |
| `audit.md` | System 2 verdict, score and the auditor's written rationale |
| `quarantined_files_snapshot/` | Mirror of the agent's workspace at the time of the freeze |
| `MANIFEST.sha256` | SHA-256 of every file above; all files are then made read-only |

The manifest makes accidental or casual modification *detectable* with `--verify`. It is not a signature: see [docs/forensics.md](docs/forensics.md) for exactly what it does and does not protect against.

---

## Repository map

```text
project_cassandra/
├── main.py                    # CLI entry point and --verify
├── core/
│   ├── cassandra_core.py      # System 1 wrapper, Scorer protocol, SIGSTOP/SIGCONT gate
│   ├── heuristics.py          # Rule-based baseline Scorer
│   ├── audit_engine.py        # System 2: Prometheus prompt, Ollama client, verdict mapping
│   ├── orchestrator.py        # Pipeline: window → score → freeze → audit → resume | seal
│   ├── quarantine.py          # Process snapshot, vault sealing, manifest verification
│   ├── hold.py                # --hold: seccomp user-notification supervisor
│   ├── snapshot.py            # Workspace checkpoints and --rollback
│   ├── swarm.py               # Cross-agent collusion graph
│   ├── policy.py              # --export-policy: Tetragon / Falco policy compiler
│   └── config.py              # Settings and CASSANDRA_* environment variables
├── telemetry/
│   ├── sniffer.py             # Tails a log file or named pipe into windows
│   ├── ebpf.py                # Kernel telemetry collector, rendering, taint tracking, deny/enforce commands
│   └── sources.py             # Tetragon / Falco as the kernel sensor
├── ebpf/                      # cassandra.bpf.c (tracepoint probes), cassandra-hard.bpf.c (security-function hooks + enforcement),
│                              #   vmlinux_min.h (CO-RE types), cassandra-ebpf.c (privileged loader), Makefile
├── tests/                     # pytest suite (no GPU or network needed; privileged eBPF tests skip without root)
├── scripts/build_release.sh   # Nuitka standalone build + tarball
├── deploy/                    # systemd unit + installer, Dockerfile + compose, Kubernetes DaemonSet, Ollama Modelfile
├── .github/workflows/         # ci.yml (tests), release.yml (tagged releases)
├── docs/                      # Architecture, configuration, deployment, forensics, development guides
├── quarantine_vault/          # Default output directory for incident bundles
├── requirements*.txt          # Runtime, inference (GPU) and dev dependencies
└── LICENSE                    # Business Source License 1.1
```

---

## Documentation

| Guide | What it covers |
|---|---|
| [Architecture](docs/architecture.md) | Pipeline stages, module responsibilities, state machine, design decisions |
| [Configuration](docs/configuration.md) | Every setting, flag and exit code; tuning the threshold |
| [Forensics](docs/forensics.md) | Vault layout, hashing, verification, and the integrity guarantees |
| [Development](docs/development.md) | Setup, tests, writing a scorer, extension points, roadmap |
| [Deployment](docs/deployment.md) | systemd, Docker and Kubernetes; capabilities; daemon auto-discovery; event exports; a central auditor |
| [Testing](docs/testing.md) | Stress-testing the license engine, open mode, every eBPF probe and the hard layer, by test and by hand |
| [eBPF](docs/ebpf.md) | Kernel telemetry: probes, the hard layer and enforcement, privileges, event reference, blind spots |
| [Licensing](docs/licensing.md) | Open mode, the optional signed licenses, the strict gate, the vendor tooling |
| [Enforcement](docs/enforcement.md) | `--hold` (stop a syscall before it runs), workspace snapshots and `--rollback` |
| [Integrations](docs/integrations.md) | Tetragon and Falco as sensors, swarm collusion, exporting lockdown policies |
| [Security notes](docs/security.md) | Threat model, known limitations and operational hardening |

---

## Licensing

Project CASSANDRA is distributed under the Business Source License 1.1 (BSL 1.1). The authoritative terms are in [LICENSE](LICENSE); this is a summary.

* **Personal & educational use:** free for individual natural persons running local testing, learning loops or academic student research.
* **Corporate & commercial use:** strictly prohibited for any entity with more than zero (0) full-time employees or gross revenue exceeding $0.00 USD. This includes internal testing, R&D safety benchmarks and proofs of concept.
* **Institutions (universities, non-profits, foundations, consortiums): contact the Licensor.** They are not covered by the personal free tier, but can request a written institutional license, which the Licensor intends to grant free of charge when the work is not funded by, shared with, or meant to benefit a commercial entity or sponsor. No institutional use is permitted until that license is issued.
* **Anti-shell clause:** any IP transfer or model licensing to a corporation within 24 months retroactively voids the evaluation license.
* **Sovereign & military exclusion:** strictly prohibited from deployment, modification or integration by any sovereign state agency, defense contractor or military entity for use in tactical or national security infrastructure.
* **Change date:** October 19, 2029, after which the work converts to the Apache License 2.0.

To obtain an institutional license (free for qualifying institutions), a paid Commercial License or a 30-day Time-Locked Enterprise Evaluation Key, contact the Licensor directly. The software runs without a license file (open mode, see [docs/licensing.md](docs/licensing.md)); that does not change the terms above (see Terms 8 and 9 of the LICENSE): a license file is how the Licensor delivers and records a written grant once the terms are agreed.
