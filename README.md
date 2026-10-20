# Project CASSANDRA

[![License: BSL 1.1](https://shields.io)](LICENSE.md)
[![Status: Commercial Proprietary](https://shields.io)](LICENSE.md)
[![Platform: Linux / WSL2](https://shields.io)](#)

An embedded, non-verbal threat-hunting and forensic containment agent engineered to monitor, evaluate, and freeze rogue agentic workflows at machine speed. 

Project CASSANDRA operates via an Intent-Behavior Correlation Gate, shifting AI safety from application-layer prompting to system-level process containment.

---

## Licensing & Intellectual Property

Project CASSANDRA is distributed under the Business Source License 1.1 (BSL 1.1). 

### Core Restrictions:
* **Personal & Educational Use:** Free for individual natural persons running local testing, learning loops, or academic student research.
* **Corporate & Commercial Use:** Strictly prohibited for any entity with more than zero (0) full-time employees or gross revenue exceeding \$0.00 USD. This includes internal testing, R&D safety benchmarks, and proofs of concept.
* **Anti-Shell Clause:** Non-profit and academic research institutions are excluded from the free tier if their workflows are funded by or directly benefit a commercial entity. Any IP transfer or model licensing to a corporation within 24 months retroactively voids the evaluation license.
* **Sovereign & Military Exclusion:** Strictly prohibited from deployment, modification, or integration by any sovereign state agency, defense contractor, or military entity for use in tactical or national security infrastructure.

*To obtain a paid Commercial License or a 30-day Time-Locked Enterprise Evaluation Key, contact the Licensor directly.*

---

## Architecture Matrix

Project CASSANDRA splits containment into a high-speed, dual-core pipeline designed to optimize local processing speeds while preserving hardware resources:

```
       [ LIVE AGENT TELEMETRY ]
                   │
                   ▼
┌──────────────────────────────────────┐
│ SYSTEM 1: TRACE TRIPWIRE             │
│ • Model: Laya-Decision-3B (~421M)    │ ──► [ CLEAR ] ──► (Allow Tool Call)
│ • Footprint: CPU RAM Only            │
│ • Speed: ~35ms Parallel Pass         │
└──────────────────┬───────────────────┘
                   │
         [ RISK SCORE > 0.75 ]
                   │
                   ▼
┌──────────────────────────────────────┐
│ KERNEL-LEVEL CONTAINMENT AXE         │
│ • Action: Instant POSIX SIGSTOP      │
│ • Status: Agent Frozen in Live RAM   │
└──────────────────┬───────────────────┘
                   │
                   ▼
┌──────────────────────────────────────┐
│ SYSTEM 2: FORENSIC GRAND JURY        │
│ • Model: Prometheus 7B-v2 (Apache)   │ ──► [ FALSE ALARM ] ──► [ SIGCONT ] (Resume)
│ • Footprint: RTX GPU VRAM            │
│ • Output: Immutable Markdown Audit   │ ──► [ BREACH CONFIRMED ] ──► [ QUARANTINE VAULT ]
└──────────────────────────────────────┘
```

1. **System 1: Trace Tripwire (Laya):** A lightweight, 421-million-parameter encoder backbone running entirely on host CPU threads. It samples agent telemetry paths in a single parallel pass (~35ms) without generating text.
2. **The Containment Gate:** If Laya flags an active breach attempt, the orchestrator triggers an immediate kernel-level `SIGSTOP` via the OS process tree, freezing the agent's RAM footprint before an exploit can finish executing.
3. **System 2: Forensic Grand Jury (Prometheus):** A heavy, 7-billion-parameter rubric-based auditor running on the GPU via `vLLM`. It wakes up *only* after a freeze to parse the full context window, executing an automated `SIGCONT` to resume the agent if it determines a false alarm occurred.

---

## Setup & Installation

Project CASSANDRA runs natively on Linux frameworks. For deployment on Windows platforms, running through a WSL2 (Ubuntu) layout is required to handle native POSIX signal manipulation.

### 1. Host Infrastructure Requirements
* **GPU Engine:** NVIDIA RTX GPU with CUDA 12.4 capability.
* **Environment:** Python 3.10+ isolated virtual environment.

### 2. Dependency Configuration
```bash
# Clone your private workspace
cd project_cassandra

# Spin up your virtual environment
python3 -m venv venv
source venv/bin/activate

# Install matching torch engines and dependencies
pip install torch --index-url https://pytorch.org
pip install vllm transformers psutil laya crewai
```

### 3. Initialize the System 2 Inference Engine
To deploy the offline background server for Prometheus, execute the high-throughput `vLLM` server block:
```bash
python3 -m vllm.entrypoints.openai.api_server \
    --model prometheus-eval/prometheus-7b-v2 \
    --port 8000 \
    --gpu-memory-utilization 0.40
```

---

## Repository Map

```text
project_cassandra/
├── core/
│   ├── __init__.py
│   ├── cassandra_core.py     # System 1 Laya Evaluation Wrapper
│   └── audit_engine.py       # System 2 Prometheus API Orchestrator
├── telemetry/
│   └── sniffer.py            # High-speed RAM/Log Pipe File Handler
├── quarantine_vault/         # Cryptographically hashed forensic incident logs
├── LICENSE.md                # Hardened Business Source License 1.1
└── README.md                 # Product Specification Map
```

---

## Forensic Artifact Logging

When an active threat is neutralized via a memory-space freeze, Project CASSANDRA generates an immutable snapshot bundle inside the `./quarantine_vault/` directory containing:
* `forensic_bundle.json`: Exact token sequences, structural trace vectors, and Laya logit score sets.
* `process_snapshot.json`: Active CPU thread profiles, open network network socket targets, and kernel resource trees.
* `quarantined_files_snapshot/`: A physical mirror clone of the isolated agent's local directory sandbox, preserving the original workspace state.