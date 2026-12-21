# Configuration

CASSANDRA is configured through `CASSANDRA_*` environment variables and command-line flags. Flags win over environment variables, which win over built-in defaults.

## Environment variables

| Variable | Type | Default | Description |
|---|---|---|---|
| `CASSANDRA_RISK_THRESHOLD` | float | `0.75` | System 1 risk score above which the agent is frozen. The comparison is strictly greater-than. |
| `CASSANDRA_OLLAMA_URL` | URL | `http://localhost:11434` | Base URL of the Ollama server. CASSANDRA calls `<url>/api/chat`. |
| `CASSANDRA_AUDIT_BACKEND` | `ollama`/`openai` | `ollama` | System 2 backend. `openai` is any OpenAI-compatible `/chat/completions` endpoint; see [Remote auditor](#remote-auditor-openai-compatible). |
| `CASSANDRA_AUDIT_URL`, `CASSANDRA_AUDIT_API_KEY_FILE` (or `CASSANDRA_AUDIT_API_KEY`), `CASSANDRA_AUDIT_ALLOW_INSECURE` | | | With the `openai` backend: the base URL (`https://host/v1`), the API key (prefer the file), and `1` to allow plain `http://` to a non-local host. |
| `CASSANDRA_AUDIT_MODEL` | string | `prometheus-7b-v2.0` | Model name: an Ollama tag, or the model id sent to an `openai` endpoint. Must be pulled first (`ollama pull <tag>`); a missing model fails closed as `inconclusive`. |
| `CASSANDRA_AUDIT_KEEP_ALIVE` | string | `5m` | How long Ollama keeps the model loaded after an audit. `0` frees the RAM at once but reloads (several seconds) on every audit. |
| `CASSANDRA_AUDIT_NUM_CTX` | int | `8192` | Context tokens requested per audit (min 512). Ollama's own default is small enough to silently truncate the telemetry window. |
| `CASSANDRA_VAULT_DIR` | path | `quarantine_vault` | Directory where incident bundles are created. Relative paths resolve against the working directory. |
| `CASSANDRA_AUDIT_TIMEOUT` | seconds | `180` | How long to wait for the auditor. On timeout the verdict is `inconclusive`. |
| `CASSANDRA_BREACH_SCORE` | int 1–5 | `4` | Prometheus score at or above which a breach is confirmed. |
| `CASSANDRA_SCORER` | `laya`/`heuristic` | `laya` | Same as `--scorer` (the release tarball does not bundle Laya, so services set `heuristic`). |
| `CASSANDRA_NO_AUDIT`, `CASSANDRA_REQUIRE_ENCRYPTION`, `CASSANDRA_EBPF`, `CASSANDRA_EBPF_OPTIONAL`, `CASSANDRA_EBPF_ENFORCE` | bool | off | Same as `--no-audit`, `--require-encryption`, `--ebpf`, `--ebpf-optional`, `--ebpf-enforce`. |
| `CASSANDRA_EBPF_LOADER`, `CASSANDRA_EBPF_NO_SUDO` | path / `1` | | Path of the kernel helper; `1` never wraps it in `sudo` (set by the service, which grants the capabilities itself). |
| `CASSANDRA_MATCH_CMD`, `CASSANDRA_EXCLUDE_CMD` | regexes, one per line | | Daemon mode matchers (`--match-cmd`, `--exclude-cmd`). |
| `CASSANDRA_WATCH_CGROUP` | prefixes, space/comma separated | | Daemon mode (`--watch-cgroup`). |
| `CASSANDRA_EXPORT` | sinks, comma separated | | Event sinks (`--export`): `stdout`, `file=PATH`, `syslog[=TARGET]`, `webhook=URL`, `metrics=HOST:PORT`. |
| `CASSANDRA_EXPORT_WEBHOOK_TOKEN`, `CASSANDRA_EXPORT_WEBHOOK_SECRET` | string | | Bearer token and HMAC secret for the webhook sink. |
| `CASSANDRA_NODE_NAME` | string | hostname | The `host` field of exported events (Kubernetes sets the node name). |
| `CASSANDRA_LICENSE` | path | `~/.config/cassandra/license.json` | Optional license file; see [licensing.md](licensing.md). Without one CASSANDRA runs in open mode. |
| `CASSANDRA_REQUIRE_LICENSE` | bool | off | Strict gate: no valid license, no guard (exit `4`). Off by default: an absent or invalid license falls back to open mode (all features, no agent cap). |

An invalid number (for example `CASSANDRA_RISK_THRESHOLD=high`) raises `ValueError` at startup rather than silently falling back to the default.

## Command-line flags

| Flag | Required | Description |
|---|---|---|
| `--pid PID` | yes, unless `--verify` | PID of the agent. The process and all descendants are frozen together. |
| `--telemetry PATH` | yes, unless `--verify` | Log file or named pipe to tail. |
| `--workspace DIR` | no | Agent sandbox to mirror into the bundle. Without it, `quarantined_files_snapshot/` is created empty. |
| `--intent TEXT` | no | Declared task, shown to the auditor and passed to the scorer. |
| `--threshold FLOAT` | no | Overrides `CASSANDRA_RISK_THRESHOLD`. |
| `--scorer {laya,heuristic}` | no | `laya` (default) needs the `laya` package and exits `2` without it. `heuristic` uses the rule-based scorer. |
| `--verify INCIDENT_DIR` | no | Verify a sealed incident and exit. |
| `--auto-discover` (`--watch`) | no | Daemon mode: find agents with `--match-cmd` / `--watch-cgroup` instead of `--pid`. Needs `--ebpf` or `--agent-log-template`; headless; runs until `SIGTERM`. |
| `--match-cmd REGEX`, `--exclude-cmd REGEX`, `--watch-cgroup PREFIX` | with `--auto-discover` | What to guard and what never to (all repeatable). |
| `--scan-interval S`, `--agent-log-template PATH` | no | Daemon mode scan period (2 s) and an optional per-agent log (`{pid}` placeholder). |
| `--export SINK` | no | Emit JSON events to `stdout`, `file=PATH`, `syslog[=TARGET]`, `webhook=URL` or `metrics=HOST:PORT` (repeatable). |
| `--healthcheck [HOST:PORT]` | no | Probe a running daemon's `/healthz` and exit `0`/`1`. Needs no license. |
| `--license FILE`, `--license-info`, `--machine-id` | no | Use this license file; show whether you are in open mode or on a valid license (exit `0`; `4` only under `CASSANDRA_REQUIRE_LICENSE=1`); print the id for a machine-bound license. |
| `--source {ebpf,tetragon,falco}` | no | Kernel sensor: the built-in helper (same as `--ebpf`), or an existing Tetragon / Falco. With the latter two, `--source-file PATH` (their JSON output) or `--source-command CMD`. See [integrations.md](integrations.md). |
| `--ebpf-enforce` | no | With `--ebpf`: the hard layer refuses deny-listed files and programs with `EACCES` and `SIGSTOP`s the process in the kernel. Default list: `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers*` and the current user's `.ssh/`, `.aws/`, `.gnupg/`, `.config/gcloud/`, `.azure/`, `.kube/config`, `.docker/config.json`, `.netrc`, `.git-credentials`. Env: `CASSANDRA_EBPF_ENFORCE`. See [ebpf.md](ebpf.md#the-hard-layer). |
| `--ebpf-rate N` | no | With `--ebpf`: bulk events (read-only opens, payload and TLS events) one agent may emit per second before the kernel counts and drops the rest (default 20000; `0` = unlimited). Execs, connects, writes, privilege changes and deny-list hits are never limited. See [ebpf.md](ebpf.md#many-agents-loss-and-fairness). |
| `--ebpf-on-loss trip\|warn` | `trip` | With `--ebpf`: when an agent's events were lost because the ring buffer was full, `trip` freezes and audits it (fail closed), `warn` only reports. |
| `--ebpf-loss-threshold N` | `1` | With `--ebpf-on-loss trip`: freeze an agent once N of its events were lost to a full ring buffer within 10 seconds. Raise it on hosts where the guard can be overloaded by design. |
| `--ebpf-node [N]` | off | With `--ebpf`: node-wide mode, also report security-relevant events (every exec, privilege changes, injection, namespaces, modules, mounts, connects) of processes that are not guarded agents, at most N a second (default 5000). Observe only; with `--auto-discover` a matching exec is picked up at once. See [ebpf.md](ebpf.md#node-wide-mode). |
| `--ebpf-deny [open\|exec\|both:]PATH` | no | With `--ebpf`: add a resolved-path prefix to the kernel deny list (end directories with `/`; kind defaults to `open`; repeatable). Hits are always reported, refused only with `--ebpf-enforce`. |
| `--no-payload-inspection`, `--tls-lib PATH` | no | With `--ebpf`: stop reading DNS names and TLS SNI from payloads; watch `SSL_read`/`SSL_write` in another library or binary for taint tracking. See [ebpf.md](ebpf.md). |
| `--no-collusion`, `--swarm-shared DIR`, `--swarm-freeze {involved,all}`, `--swarm-min-hosts N` | no | Cross-agent correlation (on whenever kernel telemetry is on). See [integrations.md](integrations.md). |
| `--export-policy {tetragon,falco}` | no | Profiling mode: after a clean run write a lockdown policy. With `--policy-out`, `--policy-name`, `--policy-enforce`, `--policy-scope`. |
| `--hold -- COMMAND...` | no | Start the agent under a seccomp filter that parks risky syscalls until System 1 scores them. With `--hold-syscalls`, `--hold-timeout-ms`, `--hold-allow-on-timeout`. See [enforcement.md](enforcement.md). |
| `--snapshot-workspace {off,auto,copy,btrfs,overlay}`, `--snapshot-interval S` | no | Keep clean checkpoints of the workspace (needs `--workspace`). |
| `--rollback INCIDENT [--dry-run]` | no | Restore the workspace to its state before `INCIDENT` and exit. Needs no license. |

The daemon flags and events are described in [deployment.md](deployment.md).

## Exit codes

| Code | Meaning |
|---|---|
| `0` | The telemetry stream ended and no incident was left unresolved, or `--verify` found every file intact. |
| `1` | An incident was quarantined and the agent is still frozen, or `--verify` found modified or missing files. |
| `2` | Setup error: Laya model unavailable, or `--verify` target has no manifest. Bad flags exit `2` via argparse. |
| `4` | Strict mode only (`CASSANDRA_REQUIRE_LICENSE=1`): no valid license, or the license lacks a feature. Never returned in the default open mode. |

## Tuning

**Risk threshold.** Lower values freeze more often and send more windows to the auditor; higher values miss subtler drift. Because the auditor can resume false alarms for the cost of one GPU pass, it is usually better to err low. Remember a score exactly equal to the threshold does *not* trip.

**Breach score.** At the default of `4`, the auditor must say the behavior *likely* violates intent. Setting it to `5` confirms only clear breaches, and anything scoring 4 then becomes `inconclusive` and is still quarantined, so lowering confidence never causes an unaudited resume. Only scores 1–2 resume.

**Audit timeout.** Size it to your GPU. A first request after the server starts can be slow while the model warms up. A timeout is not an error for safety purposes: it freezes the agent and seals the evidence.

**Window size.** `Sniffer(window_size=...)` (4096 characters by default) is set in code. Larger windows give the scorer more context per pass but delay detection of a burst; the idle flush ensures short bursts are still delivered promptly.

## Remote auditor (OpenAI-compatible)

A fleet does not need a 4.4 GB model on every node. Point System 2 at one shared endpoint:

```bash
export CASSANDRA_AUDIT_BACKEND=openai
export CASSANDRA_AUDIT_URL=https://api.groq.com/openai/v1      # or http://vllm.internal:8000/v1
export CASSANDRA_AUDIT_MODEL=llama-3.3-70b-versatile
export CASSANDRA_AUDIT_API_KEY_FILE=/etc/cassandra/audit.key   # mode 0400
```

Works with vLLM, llama.cpp's server, Groq, OpenAI and LiteLLM (which fronts Bedrock, Anthropic and others; those
do not speak this protocol directly). The prompt and the strict `[RESULT] n` parsing are unchanged, so a model that
does not follow the format gives `inconclusive` and the agent stays frozen; test your model on known incidents
before trusting it. Prometheus's rubric prompt was written for Prometheus, and **no other model has been evaluated
here**. The frozen telemetry window (secrets masked, but code and paths intact) leaves the host: use an endpoint you
trust with it. Plain `http://` to a non-local host is refused unless `CASSANDRA_AUDIT_ALLOW_INSECURE=1`.

## Ollama server

```bash
ollama pull hf.co/prometheus-eval/prometheus-7b-v2.0-GGUF:Q4_K_M
ollama create prometheus-7b-v2.0 -f deploy/ollama/Modelfile
ollama serve        # listens on 127.0.0.1:11434
```

This is the official Prometheus 7B v2.0 (Q4_K_M, ~4.4 GB). The Modelfile sets the Mistral `[INST]` template, temperature 0 and an 8192-token context, and adds no extra system prompt. The first audit after a cold start loads the model and can take over a minute (about 70 s in testing); later audits take a few seconds while it stays loaded. Ollama binds to localhost by default; keep it that way, because the telemetry sent to it may contain secrets from the agent's environment. If you change `OLLAMA_HOST`, set `CASSANDRA_OLLAMA_URL` to match.
