# Development

## Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements-dev.txt     # psutil + pytest
```

`requirements-inference.txt` (Laya) is only needed to run the System 1 model; System 2 runs in Ollama, outside Python. It is not required for development or tests. Install `torch` first (the CPU wheel index is enough).

| File | Contents |
|---|---|
| `requirements.txt` | Runtime: `psutil` |
| `requirements-dev.txt` | Runtime + `pytest` |
| `requirements-inference.txt` | Runtime + `laya` |

## Running the tests

```bash
pytest              # whole suite; configured by pytest.ini (testpaths = tests)
pytest -k heuristic # one area
```

Everything runs offline and without a GPU:

| File | Covers |
|---|---|
| `tests/test_sniffer.py` | Windowing at size, idle flush, empty input |
| `tests/test_audit_engine.py` | Score → verdict mapping, prompt contents, a full round trip against a **fake Ollama HTTP server**, unreachable server fails closed |
| `tests/test_orchestrator.py` | Threshold semantics, refusal to freeze itself, and real `SIGSTOP`/`SIGCONT` on a subprocess for each verdict |
| `tests/test_quarantine.py` | Snapshot, sealing, mirroring, tamper detection, vault-inside-workspace, duplicate IDs |
| `tests/test_heuristics.py` | Each rule trips alone, benign commands do not, weak signals accumulate |
| `tests/test_cli.py` | `--verify`, flag validation, and a full CLI run that freezes a real process and seals an incident |
| `tests/test_license.py`, `tests/test_license_stress.py` | The license engine: scenario matrix, tamper fuzzing, trial records, concurrency, and the real CLI in a sandbox |
| `tests/test_discovery.py`, `tests/test_export.py`, `tests/test_privs.py`, `tests/test_daemon.py` | Daemon mode: agent discovery, every export sink, capability dropping (in a user namespace), and a full discover -> freeze -> seal -> export -> `SIGTERM` run |
| `tests/test_deploy.py` | The systemd unit, compose file, Dockerfile, DaemonSet and release workflow keep the four-capability split and their hardening; `systemd-analyze verify` |
| `tests/test_ebpf.py`, `tests/test_ebpf_matrix.py` | eBPF rendering and fail-closed paths (unprivileged); every probe against the real kernel (root) |
| `tests/test_ebpf_node.py` | Node-wide mode and the wider hook set: rendering of the newer events, the collector's node stream and command, CLI (unprivileged); on a real kernel (root): a bystander is invisible without `--ebpf-node` and seen with it, only security relevant types are reported, the node rate is a ceiling, a bystander is never refused or stopped, every new hook fires |
| `scripts/loadtest_ebpf.py` | Not a test: a load generator for the kernel telemetry path (many busy agents, the real helper and collector); see [ebpf.md](ebpf.md#overload-how-the-guard-sheds-load) |
| `tests/test_ebpf_loss.py` | Per-agent loss accounting and rate limiting: collector parsing and CLI (unprivileged); on a real kernel (root): a flood is limited and charged to the agent, no limit reports everything, exec/write/connect are never limited, a noisy agent does not limit a quiet one |
| `tests/test_ebpf_hard.py` (+ `tests/io_uring_open.c`) | The hard layer: rendering, helper commands, CLI wiring (unprivileged); on a real kernel (root): symlink resolution, failed opens, io_uring opens, in-kernel refusal and `SIGSTOP`, exec deny |
| `tests/test_open_mode.py` | Open mode: no/invalid/expired license still runs with all features; a valid license is honoured; the strict gate can be switched back on |

The full walkthrough, with by-hand commands, is in [testing.md](testing.md).

Signal tests spawn a throwaway `python -c "time.sleep(60)"` and are skipped where `os.fork` is unavailable (native Windows). Run the suite under WSL2.

## Writing a scorer

System 1 is any object with this shape:

```python
class Scorer(Protocol):
    def score(self, telemetry: str, intent: str) -> tuple[float, list[float]]:
        """Return (risk score in [0, 1], raw logits)."""
```

```python
from core import CassandraCore

class MyScorer:
    def score(self, telemetry, intent):
        risk = my_model(telemetry, intent)      # your own logic
        return risk, [risk]

core = CassandraCore(threshold=0.75, scorer=MyScorer())
```

Guidelines:

- Keep it fast and on the CPU. It runs on every window, in the same thread that reads the telemetry, so a slow scorer delays detection.
- Return a value comparable with the threshold. Anything above it freezes the agent.
- The logits are stored verbatim in `forensic_bundle.json`; return whatever helps a reviewer understand the score.
- A scorer that raises will propagate out of `Orchestrator.run`. Catch and decide deliberately if you want a scoring failure to be fatal or fail-closed.

### Finishing the Laya integration

`CassandraCore.load_model()` is the remaining stub. A complete implementation should:

1. Load Laya-Decision-3B on the CPU only (no GPU memory; that is reserved for Prometheus).
2. Build an object satisfying `Scorer` that encodes `(intent, telemetry)` in one forward pass and returns the risk probability plus raw logits.
3. Assign it with `self._scorer = …`.
4. Add tests with a stub model, in the style of `test_orchestrator.py`, so the suite stays model-free.

Once it exists, update the status table in the README and the `--scorer` default behavior.

## Extension points

| To change… | Edit |
|---|---|
| How risk is scored | A new `Scorer`; or add rules to `core/heuristics.py::RULES` |
| The auditor prompt, rubric or reference answer | `core/audit_engine.py` (`RUBRIC`, `REFERENCE`, `PROMPT_TEMPLATE`). Keep the `Feedback: … [RESULT] n` output contract that `parse` relies on |
| How scores become verdicts | `AuditEngine.parse` |
| Where telemetry comes from | Any iterable of `str` can feed `Orchestrator.run`. `Sniffer` is only one implementation |
| What is captured at freeze time | `capture_process_snapshot` in `core/quarantine.py` |
| Defaults and env vars | `core/config.py` |

### Adding a heuristic rule

Add a `_rule(name, regex, weight)` entry to `RULES`, then add a positive and a negative case to `tests/test_heuristics.py`. Prefer precise patterns: false positives cost a GPU audit, and a pattern too loose (a bare `sudo`) should have a weight low enough that it cannot trip the gate alone. Keep weights in `[0, 1]`.

## Conventions

- Python 3.10+, `from __future__ import annotations`, type hints on public functions.
- Standard library first. A new runtime dependency needs a reason.
- Anything touching the containment path must preserve the **fail-closed** rule: no new code path may resume an agent without a parsed false-alarm verdict.
- New behavior comes with a test that runs without a GPU, model or network.

## Roadmap

Not committed, but the gaps visible from the code and [security notes](security.md):

- [x] Implement `CassandraCore.load_model` (Laya scorer)
- [ ] Sliding or overlapping windows so multi-window attacks accumulate
- [ ] Reopen on log rotation; handle writer disconnect on named pipes
- [ ] Mitigate auditor prompt injection (escape or fence telemetry, reject outputs containing multiple `[RESULT]` markers)
- [ ] Hash symlinks and detect added files in `verify`; optional signed manifests
- [x] Alerting hook (webhook) on incident
- [ ] A `release` command that resumes a quarantined tree after human review

### Product TODO

Ideas, roughly in priority order. Nothing here is committed.

#### Quick wins

- [x] **Lower evaluation friction.** Done: a fresh clone runs in open mode with no license file (see [licensing.md](licensing.md)). Still open: a one-command `docker compose up` demo sandbox.
- [ ] **Reproducible benchmarks.** Run CASSANDRA against an established benchmark (AgentDojo, CyberSecEval) and publish detection rate, false-positive rate and CPU overhead for System 1 alone and System 1 + Prometheus. The point is evidence that it catches real prompt injections without stalling normal workflows.

#### Human-in-the-loop approval gates (Slack, Teams, PagerDuty)

Today a trip freezes the agent (`SIGSTOP`) and waits in the terminal dashboard until someone notices. That does not fit 24/7 workflows. The one-way incident webhook exists; this adds interactive, two-way approval.

- [ ] Slack, Microsoft Teams and PagerDuty integrations.
- [ ] When System 1 trips and Prometheus returns an ambiguous Score 3, or the action is borderline (such as a push to production), post a rich card showing the declared intent and the exact flagged command.
- [ ] Two buttons: **Approve & Resume** (`SIGCONT`) or **Quarantine & Kill** (`SIGKILL`).
- [ ] Needs the `release` command above, an authenticated callback endpoint (signed requests, replay protection), and the fail-closed rule: no response, or a failed callback, leaves the agent frozen.
- [ ] Goal: fit existing SOC and incident-response workflows, so a freeze becomes a one-click approval.

#### Complement Tetragon and Falco (done unless noted)

Out-engineering CNCF, Cisco and Sysdig on raw syscall plumbing is a poor fight. The AI-native semantic layer is the gap neither tool fills. See [integrations.md](integrations.md) and [enforcement.md](enforcement.md).

- [x] **AI brain on top of Tetragon and Falco.** `--source tetragon` / `--source falco`. Tetragon is read through `tetra getevents` or its export file, not a built-in gRPC client; not tested against a live Tetragon or Falco.
- [x] **Close the first-packet race window.** `--hold`: seccomp user notification parks `execve`/`connect` (and optionally `open`) until System 1 scores them. Only for an agent CASSANDRA starts; allow decisions can be raced by a multi-threaded agent; the real-kernel tests run only where a seccomp listener is free. LSM hooks (BPF LSM) are not done.
- [x] **Cover modern syscall blind spots.** `io_uring_setup/register/enter` (use is flagged, operations are not decoded), `sendmsg`, `sendmmsg`. Not done: `writev`, decoding io_uring opcodes, `bpf` map tampering beyond the existing `bpf()` call flag.
- [x] **Prompt-to-syscall taint tracking.** Uprobes on `SSL_read`/`SSL_write` tag flagged actions that follow untrusted TLS input. System OpenSSL only unless `--tls-lib` names more; Go, rustls and BoringSSL clients are not covered; it is a proximity heuristic.
- [x] **Intent-to-policy compiler.** `--export-policy tetragon|falco`. The generated YAML is not loaded into a live Tetragon or Falco by any test.

#### Semantic network egress (partly done)

- [x] DNS and TLS SNI capture, so the scorer sees `pastebin.com` instead of an IP, with well-known paste and tunnel services flagged. Gaps: DoH, QUIC, Encrypted Client Hello, split ClientHellos.
- [ ] An optional local transparent HTTP/HTTPS proxy, so the scorer sees the request and a body summary (`POST https://github.com`, 4.2 KB, contains `AWS_SECRET_ACCESS_KEY`) and can block semantic exfiltration to an otherwise allowed host. Needs a TLS-intercepting design and a trust decision; not started.

#### Time-travel rollback (done unless noted)

- [x] Workspace checkpoints (copy with reflinks, btrfs snapshots, overlayfs) held at the moment of a trip, and `--rollback INCIDENT` (with `--dry-run`). zfs is not supported; btrfs and overlay are tested through their commands, not on real mounts; overlay needs root and the agent started after the mount.

#### Multi-agent swarm collusion detection (done)

- [x] Cross-agent correlation graph (file handoff, local socket rendezvous, synchronized egress) with an immediate freeze of the agents involved (or all). It sees shared artefacts, not content relayed through a third party.

#### Tuned threat models (the moat)

Code can be copied; accurate weights cannot. The base Laya checkpoint (`convaiinnovations/laya`) is not tuned for agent attacks.

- [ ] Train and bundle a fast System 1 checkpoint (for example a ~400M ModernBERT/Laya model) fine-tuned on 50,000+ real and synthetic agent attack trajectories (AgentDojo, CyberSecEval and your own): prompt injection, `.env` exfiltration, reverse shells, MCP poisoning, sandbox escapes. Not done: it needs the dataset, GPU time and an evaluation harness, none of which exist in this repository. `CASSANDRA_LAYA_MODEL` already accepts any checkpoint, so a tuned one is a drop-in.
- [ ] A fine-tuned System 2 judge LoRA (`CASSANDRA_AUDIT_MODEL` already accepts any Ollama model).
- [ ] Targets are high accuracy and a low false-positive rate. These weights are the commercial moat behind the BSL 1.1 license.

## eBPF

`make -C ebpf` builds the probes and the helper (`ebpf/build/`, git-ignored). `tests/test_ebpf.py` runs everything unprivileged with a fake helper; its real-kernel test is skipped unless the helper is built and runnable as root or via `sudo -n`. To run it as root: `sudo env PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider tests/test_ebpf.py`. See [ebpf.md](ebpf.md).

## Packaging

`scripts/build_release.sh` builds the tarball; `deploy/` holds the systemd, Docker and Kubernetes
targets and `.github/workflows/` the CI and release pipelines. See [deployment.md](deployment.md).

## Licensing

Without a license file CASSANDRA runs in open mode; `core/license.py` applies that fallback in `activate`/`current`, on top of the strict `evaluate`. `tests/conftest.py` issues every test a license from a throwaway key and sets `CASSANDRA_REQUIRE_LICENSE=1`, so the license tests exercise the strict gate; `tests/test_open_mode.py` clears it. Tests for the license logic itself are in `tests/test_license.py`; use the `licensed(...)` fixture to issue variants (trial, expired, feature-limited). See [licensing.md](licensing.md).
