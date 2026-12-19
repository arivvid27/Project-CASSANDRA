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

- [ ] Implement `CassandraCore.load_model` for Laya-Decision-3B
- [ ] Sliding or overlapping windows so multi-window attacks accumulate
- [ ] Reopen on log rotation; handle writer disconnect on named pipes
- [ ] Mitigate auditor prompt injection (escape or fence telemetry, reject outputs containing multiple `[RESULT]` markers)
- [ ] Hash symlinks and detect added files in `verify`; optional signed manifests
- [ ] Alerting hook (webhook / syslog) on incident
- [ ] A `release` command that resumes a quarantined tree after human review

## eBPF

`make -C ebpf` builds the probes and the helper (`ebpf/build/`, git-ignored). `tests/test_ebpf.py` runs everything unprivileged with a fake helper; its real-kernel test is skipped unless the helper is built and runnable as root or via `sudo -n`. To run it as root: `sudo env PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -m pytest -p no:cacheprovider tests/test_ebpf.py`. See [ebpf.md](ebpf.md).

## Packaging

`scripts/build_release.sh` builds the tarball; `deploy/` holds the systemd, Docker and Kubernetes
targets and `.github/workflows/` the CI and release pipelines. See [deployment.md](deployment.md).

## Licensing

`tests/conftest.py` issues every test a license from a throwaway key. Tests for the license logic itself are in `tests/test_license.py`; use the `licensed(...)` fixture to issue variants (trial, expired, feature-limited). See [licensing.md](licensing.md).
