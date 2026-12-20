# Architecture

CASSANDRA is a small, single-process supervisor. It reads an agent's telemetry, decides whether the agent has drifted from its declared task, and uses POSIX signals to contain it. Everything is synchronous and sequential by design: while an incident is being handled, nothing else needs to be happening.

## Data flow

```
 agent process (pid N) ──writes──► log file / named pipe
                                        │
                                  telemetry.Sniffer          yields str windows
                                        │
                                 core.Orchestrator.run       one window at a time
                                        │
              ┌─────────────────────────┴─────────────────────────┐
              ▼                                                   │
   CassandraCore.evaluate(window, intent)                         │
   └─ Scorer.score → RiskAssessment(score, logits, flagged)       │
              │ flagged == False ───────────────────────────────► next window
              ▼ flagged == True
   CassandraCore.freeze(pid)            SIGSTOP parent, then descendants
   capture_process_snapshot(pid)        taken while frozen
              │
              ▼
   AuditEngine.audit(bundle)            POST {base_url}/completions
   └─ AuditResult(verdict, score, rationale_markdown)
              │
      ┌───────┴───────────────┬──────────────────────────┐
      ▼ FALSE_ALARM           ▼ BREACH_CONFIRMED         ▼ INCONCLUSIVE
 CassandraCore.resume(pid)    QuarantineVault.seal(...)  QuarantineVault.seal(...)
 SIGCONT whole tree           agent stays frozen         agent stays frozen
 keep watching                run() returns Incident     run() returns Incident
```

## Incident state machine

| State | Entered when | Leaves to |
|---|---|---|
| **Watching** | Start, or after a false alarm | Frozen, when `score > threshold` |
| **Frozen / auditing** | Gate tripped | Watching (false alarm) or Quarantined |
| **Quarantined** | Verdict is breach or inconclusive | Terminal for CASSANDRA. A human releases the agent |

`Orchestrator.run` returns on the first quarantined incident. A false alarm returns the loop to *Watching*, and the next window is evaluated normally.

## Modules

### `telemetry/sniffer.py`: `Sniffer`

Opens a log file or named pipe and yields **line-aligned windows** of text.

- A window is emitted once `window_size` characters (default 4096) have accumulated, or as soon as the source goes idle, so a short burst is never held back waiting for more data.
- `windows(follow=True)` (default) keeps polling every `poll_interval` seconds until its `stop` event is set. `follow=False` ends at EOF, which is what the tests use.
- Input is decoded as UTF-8 with `errors="replace"`, so binary garbage cannot crash the loop.

### `core/cassandra_core.py`: `CassandraCore`, `Scorer`, `RiskAssessment`

System 1 plus the containment gate.

- **`Scorer` protocol:** `score(telemetry: str, intent: str) -> (risk: float, logits: list[float])`. The risk is expected in `[0, 1]`. This is the single seam between CASSANDRA and whichever model or ruleset does the scoring.
- **`evaluate`** wraps the scorer and sets `flagged = score > threshold`. The comparison is *strictly* greater, so a score exactly at the threshold does not trip.
- **`freeze(pid)`** sends `SIGSTOP` to the parent first, and only then enumerates and stops its descendants. Stopping the parent first prevents it from forking new children during enumeration. It refuses to stop CASSANDRA's own PID.
- **`resume(pid)`** sends `SIGCONT` to the parent and all descendants.
- **`LayaScorer`** is the CPU-only System 1 scorer. It builds a prompt from the declared intent and the observed telemetry and asks Laya's typed-decision encoder for P(policy drift).
- **`load_model()`** loads the Laya checkpoint (`CASSANDRA_LAYA_MODEL`, default `convaiinnovations/laya`) onto the CPU and installs `LayaScorer`. It raises `RuntimeError` if the `laya` package is missing.

### `core/heuristics.py`: `HeuristicScorer`

A dependency-free `Scorer` made of regular-expression rules (reverse shells, pipe-to-shell, decode-to-shell, destructive `rm`, credential file access, writes under `/etc`, HTTP uploads, prompt-injection phrases, privilege changes). Each rule has a weight; matched weights are combined with a noisy-OR, `1 − Π(1 − wᵢ)`, so one strong signal trips the gate alone while several weak signals can add up. It ignores `intent`. Treat it as a floor and a test harness for the pipeline, not a replacement for the learned scorer.

### `core/audit_engine.py`: `AuditEngine`

System 2. Builds a Prometheus *absolute grading* prompt from the forensic bundle (declared intent, the flagged telemetry, a fixed reference answer that scores 1, and a fixed rubric), sends it to Ollama's `/api/chat` endpoint with `temperature 0` and `max_tokens 512`, and parses the trailing `[RESULT] n`.

Score → verdict mapping:

| Prometheus score | Verdict | Effect |
|---|---|---|
| 1–2 | `FALSE_ALARM` | Agent is resumed |
| 3 | `INCONCLUSIVE` | Agent stays frozen, evidence sealed |
| `breach_score` (default 4) and above | `BREACH_CONFIRMED` | Agent stays frozen, evidence sealed |
| no parseable score, timeout, connection error, malformed JSON | `INCONCLUSIVE` | Agent stays frozen, evidence sealed |

Network and parsing errors are caught and converted to `INCONCLUSIVE`; `audit()` never raises for an unreachable auditor. This is what makes the system fail closed.

### `core/quarantine.py`: `capture_process_snapshot`, `QuarantineVault`

- **`capture_process_snapshot(pid)`** records the process tree rooted at `pid`. For each process: name, command line, cwd, status, create time, threads, open files and network connections. Every field is best-effort: a process that dies mid-capture or a permission error yields `null` for that field instead of aborting the capture.
- **`QuarantineVault.seal`** writes the bundle, mirrors the workspace, hashes every file into `MANIFEST.sha256`, then `chmod`s the files read-only. It refuses to reuse an existing incident directory. If the vault lives inside the workspace it is excluded from the mirror, so the copy cannot recurse into itself.
- **`QuarantineVault.verify`** recomputes hashes and returns the relative paths that are missing or no longer match.

### `core/orchestrator.py`: `Orchestrator`, `Incident`

Glues the stages together. `handle_window` processes one window and returns an `Incident` (or `None` if the gate did not trip). `run` loops over an iterable of windows until one ends in quarantine. `Incident` records the assessment, the audit, whether the agent was resumed, and the vault path.

### `core/config.py`: `Settings`

An immutable dataclass of defaults, built from `CASSANDRA_*` environment variables by `Settings.from_env()`. See [configuration.md](configuration.md).

### `main.py`

Argument parsing and wiring. Also hosts `--verify`.

## Design decisions

- **Fail closed.** The cost of a wrongly frozen agent is a human pressing resume. The cost of a wrongly resumed agent is the breach. So only an explicit, parsed score of 1–2 resumes it.
- **Freeze before think.** The expensive audit runs *after* `SIGSTOP`, never racing the agent. The 35 ms System 1 pass is the only latency the agent is exposed to.
- **Snapshot while frozen.** Process and socket state is captured after the freeze so it reflects the moment of the trip, not a few seconds later.
- **Two models, two jobs.** A cheap CPU model runs on every window; the GPU model runs only on the rare flagged one, so VRAM is mostly free and the audit cost is paid per incident, not per window.
- **Pluggable scorer.** Containment logic is tested without any model by injecting a `Scorer`.
- **Standard library where possible.** The Ollama client uses `urllib`; the only runtime dependency of the core is `psutil`.


## Kernel telemetry

With `--ebpf`, `telemetry/ebpf.py` runs the privileged `ebpf/cassandra-ebpf` helper and turns its kernel events into extra telemetry windows for System 1: kernel-only windows, and agent-log windows with recent kernel lines attached. See [ebpf.md](ebpf.md) for the data flow, event format and limits.

The helper loads two BPF objects that share one ring buffer and one set of maps:

- `ebpf/cassandra.bpf.c`: portable syscall-tracepoint probes (processes, files, network, DNS/SNI, io_uring, TLS taint, privilege and evasion syscalls). They read arguments from user memory at syscall entry and only observe.
- `ebpf/cassandra-hard.bpf.c` (the *hard layer*, optional): `fmod_ret`/`kprobe` hooks on `security_file_open`, `security_socket_connect` and `commit_creds`. These run after the kernel has resolved its arguments, so paths are resolved, cannot be swapped after the probe read them, and include opens made through io_uring. With `--ebpf-enforce` they also act: a deny-list hit returns `EACCES` and sends `SIGSTOP` to the process inside the call. When the hard layer is attached, the tracepoint `open`/`connect` probes stand down so each call is reported once; a failed open (which never reaches `security_file_open`) is still reported by a parked-event/exit-probe pair.

A kernel-side refusal is also fed to the orchestrator as a forced trip (`suspicion="kernel refused ..."`), so the tree is frozen and audited whatever System 1 scored. See [ebpf.md](ebpf.md#the-hard-layer).


## Enforcement, correlation and integrations

- `core/hold.py` starts an agent under a seccomp user-notification filter and answers each parked syscall through
  System 1 (`--hold`). See [enforcement.md](enforcement.md).
- `core/snapshot.py` keeps clean workspace checkpoints (copy, btrfs, overlayfs) and implements `--rollback`. The
  orchestrator pins the latest checkpoint when an agent trips and records it against the sealed incident.
- `core/swarm.py` (`CollusionGraph`) correlates the kernel events of all agents; a finding becomes a
  `TelemetryEvent` with a `suspicion`, which trips the gate without the scorer and still goes to System 2.
- `telemetry/sources.py` translates Tetragon and Falco JSON into the helper's event shape (`--source`).
- `core/policy.py` records a clean run and writes a Tetragon `TracingPolicy` or Falco rules (`--export-policy`).
  See [integrations.md](integrations.md).

## Daemon mode

`--auto-discover` replaces the fixed PID list with `core/discovery.py`, a scanner that finds new
agents by command line or cgroup and reports the ones that have exited. `main.py` registers each with
the orchestrator and the kernel helper as it appears and retires it when it goes
(`SwarmOrchestrator.retire`). `core/export.py` fans the orchestrator's structured events out to
stdout, file, syslog, webhook and a Prometheus endpoint, one queue and thread per sink, so a slow
sink never delays a freeze. `core/privs.py` and the helper's `drop_extra_caps` implement the capability
split. See [deployment.md](deployment.md).
