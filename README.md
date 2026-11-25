# Project CASSANDRA

[![License: BSL 1.1](https://img.shields.io/badge/license-BSL%201.1-blue)](LICENSE)
[![Status: Commercial Proprietary](https://img.shields.io/badge/status-commercial%20proprietary-lightgrey)](LICENSE)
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
│ • Model: Prometheus 7B-v2 via vLLM   │ ──► [ FALSE ALARM ]   ──► SIGCONT (resume)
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
| System 2 audit client (Prometheus over vLLM, verdict mapping, fail-closed) | Implemented, tested |
| Quarantine vault (bundle, workspace mirror, SHA-256 manifest, `--verify`) | Implemented, tested |
| Rule-based baseline scorer (`--scorer heuristic`) | Implemented, tested |
| **System 1 Laya model loading** (`CassandraCore.load_model`) | **Not implemented.** Raises `NotImplementedError`; use `--scorer heuristic` or plug in your own `Scorer` |

Until `load_model` is written, the default `--scorer laya` exits with code `2`. The rest of the pipeline is fully exercised by the test suite (47 tests).

---

## Requirements

- **OS:** Linux, or Windows via WSL2 (Ubuntu). CASSANDRA relies on POSIX signals and `/proc`-style process inspection.
- **Python:** 3.10 or newer, in a virtual environment.
- **For System 2:** an NVIDIA RTX GPU with CUDA 12.4 and a running vLLM server (see below).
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

Without a vLLM server the audit step cannot be reached, so any trip ends as `inconclusive`: the agent stays frozen and the evidence is sealed. That is the intended fail-closed behavior and a safe way to try the pipeline.

### With the full stack (GPU)

```bash
# Install torch for your CUDA version first, then the serving dependencies.
pip install torch --index-url https://download.pytorch.org/whl/cu124
pip install -r requirements-inference.txt

# Start the System 2 auditor (leave running).
python3 -m vllm.entrypoints.openai.api_server \
    --model prometheus-eval/prometheus-7b-v2 \
    --port 8000 \
    --gpu-memory-utilization 0.40
```

CASSANDRA talks to `http://localhost:8000/v1` by default; change it with `CASSANDRA_VLLM_URL`.

### Run the tests

```bash
pip install -r requirements-dev.txt
pytest
```

The tests need no GPU, model or network; the auditor is exercised against a local fake vLLM server.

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
    auditor=AuditEngine(base_url=settings.vllm_base_url, model=settings.prometheus_model),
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
| `CASSANDRA_VLLM_URL` | `http://localhost:8000/v1` | OpenAI-compatible endpoint serving Prometheus |
| `CASSANDRA_AUDIT_MODEL` | `prometheus-eval/prometheus-7b-v2` | Model name sent to the endpoint |
| `CASSANDRA_VAULT_DIR` | `quarantine_vault` | Where incident bundles are written |
| `CASSANDRA_AUDIT_TIMEOUT` | `120` | Seconds to wait for the auditor before failing closed |
| `CASSANDRA_BREACH_SCORE` | `4` | Prometheus score (1–5) at or above which a breach is confirmed |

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
│   ├── audit_engine.py        # System 2: Prometheus prompt, vLLM client, verdict mapping
│   ├── orchestrator.py        # Pipeline: window → score → freeze → audit → resume | seal
│   ├── quarantine.py          # Process snapshot, vault sealing, manifest verification
│   └── config.py              # Settings and CASSANDRA_* environment variables
├── telemetry/
│   └── sniffer.py             # Tails a log file or named pipe into windows
├── tests/                     # pytest suite (no GPU or network needed)
├── docs/                      # Architecture, configuration, forensics, development guides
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
| [Security notes](docs/security.md) | Threat model, known limitations and operational hardening |

---

## Licensing

Project CASSANDRA is distributed under the Business Source License 1.1 (BSL 1.1). The authoritative terms are in [LICENSE](LICENSE); this is a summary.

* **Personal & educational use:** free for individual natural persons running local testing, learning loops or academic student research.
* **Corporate & commercial use:** strictly prohibited for any entity with more than zero (0) full-time employees or gross revenue exceeding $0.00 USD. This includes internal testing, R&D safety benchmarks and proofs of concept.
* **Anti-shell clause:** non-profit and academic research institutions are excluded from the free tier if their workflows are funded by or directly benefit a commercial entity. Any IP transfer or model licensing to a corporation within 24 months retroactively voids the evaluation license.
* **Sovereign & military exclusion:** strictly prohibited from deployment, modification or integration by any sovereign state agency, defense contractor or military entity for use in tactical or national security infrastructure.
* **Change date:** October 19, 2029, after which the work converts to the Apache License 2.0.

To obtain a paid Commercial License or a 30-day Time-Locked Enterprise Evaluation Key, contact the Licensor directly.
